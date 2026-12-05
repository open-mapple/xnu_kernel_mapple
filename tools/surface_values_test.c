/*
 * iokit/Kernel/arm/MappleSurfaceValues.h on this machine: selector 10's reply, read the way iOS 18's
 * IOSurfaceClientUpdateNonBulkValueCache reads it (IOCFUnserializeWithSize at 0xc, generation at 4).
 *   cc -Wall tools/surface_values_test.c -framework IOKit -framework CoreFoundation -o surface_values_test && ./surface_values_test
 */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOCFSerialize.h>
#include <IOKit/IOCFUnserialize.h>
#include "../iokit/Kernel/arm/MappleSurfaceValues.h"

int
main(void)
{
	CFStringRef k = CFSTR("IOSurfaceName");
	CFStringRef v = CFSTR("wallpaper");
	CFDictionaryRef d = CFDictionaryCreate(NULL, (const void **)&k, (const void **)&v, 1,
	    &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFDataRef ser = IOCFSerialize(d, kIOCFSerializeToBinary);
	assert(ser != NULL);
	uint32_t n = (uint32_t)CFDataGetLength(ser), gen = 7, got;
	uint32_t total = MAPPLE_SURFACE_VALUES_OUT + n;
	uint8_t *buf = calloc(1, 0x4000);
	mapple_surface_values_reply(buf, CFDataGetBytePtr(ser), n, gen);

	CFStringRef err = NULL;
	CFTypeRef back = IOCFUnserializeWithSize((const char *)buf + 0xc, total - 0xc, NULL, 0, &err);
	assert(back != NULL && CFGetTypeID(back) == CFDictionaryGetTypeID() && CFEqual(back, d));
	memcpy(&got, buf + 4, 4);
	assert(got == gen);

	/* the old layout (data at 8) is what crashed SpringBoard: IOKit can't read it at 0xc */
	memmove(buf + 8, buf + 0xc, n);
	assert(IOCFUnserializeWithSize((const char *)buf + 0xc, total - 0xc - 4, NULL, 0, NULL) == NULL);

	printf("surface_values_test: ok\n");
	return 0;
}
