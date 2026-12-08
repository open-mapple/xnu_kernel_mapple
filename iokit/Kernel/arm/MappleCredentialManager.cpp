/*
 * Built-in AppleCredentialManager: just enough for Settings to hold the
 * passcode it verified in a LocalAuthentication context and read it back for
 * a change (MappleCredentialManagerContexts.h). libACM opens
 * IOServiceMatching("AppleCredentialManager") with type 0 and sends every
 * command through struct selector 0; selector 2 asks for its log level.
 */
#include <pexpert/arm64/board_config.h>

#if defined(MAPPLE_PLATFORM)
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOKitKeys.h>
#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <sys/proc.h>
#include <sys/random.h>
#include <pexpert/pexpert.h>

__BEGIN_DECLS
#include <corecrypto/cc.h>
__END_DECLS
#include "MappleCredentialManagerContexts.h"

extern int mapple_aks_check_passcode(const uint8_t *pw, size_t len);

static IOLock *gACMLock;
static struct mapple_acm gACM;
static uint32_t gACMLog;
static uint8_t gACMSeen[256 / 8];

/*
 * Contexts belong to a process, not a connection: coreauthd opens the service
 * twice (LocalAuthenticationCore's libACM and ModuleACM's each keep their own),
 * creates through one and adds the credential through the other. A process's
 * contexts go when its last connection closes.
 */
static struct {
	uint64_t owner;
	uint32_t open;
} gACMOwners[32];

static void
mapple_acm_opened(uint64_t owner)
{
	int i, freei = -1;

	for (i = 0; i < 32; i++) {
		if (gACMOwners[i].open != 0 && gACMOwners[i].owner == owner) {
			gACMOwners[i].open++;
			return;
		}
		if (gACMOwners[i].open == 0 && freei < 0) {
			freei = i;
		}
	}
	if (freei >= 0) {
		gACMOwners[freei].owner = owner;
		gACMOwners[freei].open = 1;
	}
}

static bool
mapple_acm_closed(uint64_t owner)
{
	for (int i = 0; i < 32; i++) {
		if (gACMOwners[i].open != 0 && gACMOwners[i].owner == owner) {
			return --gACMOwners[i].open == 0;
		}
	}
	return false;   /* not counted (table full): its contexts stay until reused slots run out */
}

static void
mapple_acm_random(void *buf, size_t len)
{
	read_random(buf, (u_int)len);
}

class AppleCredentialManager : public IOService {
	OSDeclareDefaultStructors(AppleCredentialManager);

public:
	bool start(IOService *provider) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleCredentialManager, IOService);

bool
AppleCredentialManager::start(IOService *provider)
{
	if (!IOService::start(provider)) {
		return false;
	}
	gACMLock = IOLockAlloc();
	if (gACMLock == NULL) {
		return false;
	}
	PE_parse_boot_argn("mp_aks_log", &gACMLog, sizeof(gACMLog));
	setProperty(kIOUserClientClassKey, "AppleCredentialManagerUserClient");
	registerService();
	IOLog("ACM: AppleCredentialManager registered (contexts for the key store's passcode only)\n");
	return true;
}

class AppleCredentialManagerUserClient : public IOUserClient {
	OSDeclareDefaultStructors(AppleCredentialManagerUserClient);

	uint64_t owner = 0;

public:
	IOReturn clientClose(void) APPLE_KEXT_OVERRIDE;
	IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
	    IOExternalMethodDispatch *dispatch, OSObject *target,
	    void *reference) APPLE_KEXT_OVERRIDE;
};

OSDefineMetaClassAndStructors(AppleCredentialManagerUserClient, IOUserClient);

IOReturn
AppleCredentialManagerUserClient::clientClose(void)
{
	IOLockLock(gACMLock);
	if (owner != 0 && mapple_acm_closed(owner)) {
		mapple_acm_close(&gACM, owner);
	}
	IOLockUnlock(gACMLock);
	terminate();
	return kIOReturnSuccess;
}

IOReturn
AppleCredentialManagerUserClient::externalMethod(uint32_t selector, IOExternalMethodArguments *args,
    __unused IOExternalMethodDispatch *dispatch, __unused OSObject *target, __unused void *reference)
{
	uint8_t in[0x200], out[0x100];
	size_t inlen, outlen;
	int rc;

	if (selector == 2) {
		if (args->scalarOutputCount < 1) {
			return kIOReturnBadArgument;
		}
		args->scalarOutput[0] = 0;
		args->scalarOutputCount = 1;
		return kIOReturnSuccess;
	}
	if (selector != 0 || args->structureInputDescriptor != NULL || args->structureInput == NULL ||
	    args->structureInputSize > sizeof(in)) {
		return kIOReturnBadArgument;
	}
	inlen = args->structureInputSize;
	memcpy(in, args->structureInput, inlen);
	uint8_t cmd = inlen > 4 ? in[4] : 0;
	outlen = args->structureOutputDescriptor != NULL ? args->structureOutputDescriptor->getLength() :
	    (args->structureOutput != NULL ? args->structureOutputSize : 0);
	if (outlen > sizeof(out)) {
		outlen = sizeof(out);
	}

	IOLockLock(gACMLock);
	if (owner == 0) {
		owner = proc_uniqueid(current_proc_EXTERNAL());
		mapple_acm_opened(owner);
	}
	rc = mapple_acm_command(&gACM, owner, in, inlen, out, &outlen,
	    mapple_aks_check_passcode, mapple_acm_random);
	IOLockUnlock(gACMLock);
	cc_clear(sizeof(in), in);

	if (rc == MAPPLE_ACM_OK && outlen > 0) {
		IOMemoryDescriptor *md = args->structureOutputDescriptor;
		if (md != NULL) {
			if (md->prepare() != kIOReturnSuccess) {
				rc = MAPPLE_ACM_FAIL;
			} else {
				if (md->writeBytes(0, out, outlen) != outlen) {
					rc = MAPPLE_ACM_FAIL;
				}
				md->complete();
			}
			args->structureOutputDescriptorSize = rc == MAPPLE_ACM_OK ? (uint32_t)outlen : 0;
		} else {
			memcpy(args->structureOutput, out, outlen);
		}
	}
	cc_clear(sizeof(out), out);
	if (args->structureOutputDescriptor == NULL) {
		args->structureOutputSize = rc == MAPPLE_ACM_OK ? (uint32_t)outlen : 0;
	}

	bool first = rc != MAPPLE_ACM_OK && (gACMSeen[cmd / 8] & (1u << (cmd % 8))) == 0;
	if (first) {
		gACMSeen[cmd / 8] |= (uint8_t)(1u << (cmd % 8));
	}
	if (gACMLog != 0 || first) {
		char name[32];
		proc_selfname(name, sizeof(name));
		IOLog("ACM: %s command 0x%02x in %zu out %zu -> %d\n", name, cmd, inlen, outlen, rc);
	}
	return (IOReturn)rc;
}
#endif /* MAPPLE_PLATFORM */
