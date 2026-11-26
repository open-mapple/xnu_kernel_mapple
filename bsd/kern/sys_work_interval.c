/*
 * Copyright (c) 2015 Apple Inc. All rights reserved.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_START@
 *
 * This file contains Original Code and/or Modifications of Original Code
 * as defined in and that are subject to the Apple Public Source License
 * Version 2.0 (the 'License'). You may not use this file except in
 * compliance with the License. The rights granted to you under the License
 * may not be used to create, or enable the creation or redistribution of,
 * unlawful or unlicensed copies of an Apple operating system, or to
 * circumvent, violate, or enable the circumvention or violation of, any
 * terms of an Apple operating system software license agreement.
 *
 * Please obtain a copy of the License at
 * http://www.opensource.apple.com/apsl/ and read it before using this file.
 *
 * The Original Code and all software distributed under the License are
 * distributed on an 'AS IS' basis, WITHOUT WARRANTY OF ANY KIND, EITHER
 * EXPRESS OR IMPLIED, AND APPLE HEREBY DISCLAIMS ALL SUCH WARRANTIES,
 * INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE, QUIET ENJOYMENT OR NON-INFRINGEMENT.
 * Please see the License for the specific language governing rights and
 * limitations under the License.
 *
 * @APPLE_OSREFERENCE_LICENSE_HEADER_END@
 */
#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/kernel_types.h>
#include <sys/sysproto.h>
#include <sys/priv.h>
#include <sys/work_interval.h>
#include <kern/sched_prim.h>
#include <kern/thread.h>
#include <kern/task.h>
#include <kern/work_interval.h>

#include <libkern/libkern.h>

#if defined(MAPPLE_PLATFORM)
#include <pexpert/pexpert.h>

/*
 * work_interval_instance_start/update/finish (ops 6-8, not in xnu's open sources): taken as advisory hints, with no
 * scheduler change, so os_workgroup_interval_start stops failing. mp_wi_instance=0 gives the old ENOTSUP.
 * The 0x60-byte instance, from libsystem_kernel 22H374: +0x00 work interval id, +0x08 instance id (0 until started;
 * update and finish skip the call while it is 0), +0x10 start, +0x18 finish, +0x20 deadline, +0x28 complexity,
 * +0x30 create flags, +0x38..0x5f telemetry (left alone).
 */
#define WI_INSTANCE_LEN 0x60

static int
mapple_wi_reject(uint32_t op, const char *why)
{
	static uint32_t lines;

	if (os_atomic_inc_orig(&lines, relaxed) < 16) {
		printf("work_interval: %s[%d] op %u refused: %s\n", proc_best_name(current_proc()), proc_selfpid(), op, why);
	}
	return EINVAL;
}

static int
mapple_wi_instance(struct work_interval_ctl_args *uap)
{
	static int enabled = -1;
	static uint64_t next_id;
	uint64_t inst[WI_INSTANCE_LEN / sizeof(uint64_t)];
	int error;

	if (enabled < 0) {
		uint32_t on = 1;
		(void)PE_parse_boot_argn("mp_wi_instance", &on, sizeof(on));
		enabled = on != 0;
	}
	if (!enabled) {
		return ENOTSUP;
	}
	if (uap->arg == USER_ADDR_NULL) {
		return mapple_wi_reject(uap->operation, "no instance");
	}
	if (uap->work_interval_id == 0) {
		return mapple_wi_reject(uap->operation, "work interval id 0");
	}
	if (uap->len != WI_INSTANCE_LEN) {
		return mapple_wi_reject(uap->operation, "instance length");
	}
	if ((error = copyin(uap->arg, inst, sizeof(inst)))) {
		return error;
	}
	if (inst[0] != uap->work_interval_id) {
		return mapple_wi_reject(uap->operation, "instance of another work interval");
	}
	if (!kern_work_interval_is_current(current_thread(), uap->work_interval_id)) {
		return mapple_wi_reject(uap->operation, "not the thread's work interval");
	}
	if (uap->operation == WORK_INTERVAL_OPERATION_INSTANCE_START && inst[1] == 0) {
		uint64_t id = os_atomic_inc(&next_id, relaxed);

		return copyout(&id, uap->arg + sizeof(uint64_t), sizeof(id));
	}
	return 0;
}
#endif

int
work_interval_ctl(__unused proc_t p, struct work_interval_ctl_args *uap,
    __unused int32_t *retval)
{
	uint32_t        operation = uap->operation;
	int             error = 0;
	kern_return_t   kret = KERN_SUCCESS;
	struct work_interval_notification notification;

	struct work_interval_create_params create_params;
	struct kern_work_interval_create_args create_args;
	struct work_interval_workload_id_params workload_id_params;
	struct kern_work_interval_workload_id_args workload_id_args;
	mach_port_name_t port_name;

	switch (operation) {
#if defined(MAPPLE_PLATFORM)
	case WORK_INTERVAL_OPERATION_INSTANCE_START:
	case WORK_INTERVAL_OPERATION_INSTANCE_UPDATE:
	case WORK_INTERVAL_OPERATION_INSTANCE_FINISH:
		return mapple_wi_instance(uap);
#endif
	case WORK_INTERVAL_OPERATION_CREATE:
		return ENOTSUP;
	case WORK_INTERVAL_OPERATION_CREATE2:
		if (uap->arg == USER_ADDR_NULL || uap->work_interval_id != 0) {
			return EINVAL;
		}
		if (uap->len < sizeof(create_params)) {
			return EINVAL;
		}

		if ((error = copyin(uap->arg, &create_params, sizeof(create_params)))) {
			return error;
		}

		if ((error = priv_check_cred(kauth_cred_get(), PRIV_WORK_INTERVAL, 0)) != 0) {
			return error;
		}

		create_args = (struct kern_work_interval_create_args) {
			.wica_id            = create_params.wicp_id,
			.wica_port          = create_params.wicp_port,
			.wica_create_flags  = create_params.wicp_create_flags,
		};

		kret = kern_work_interval_create(current_thread(), &create_args);

		/* thread already has a work interval */
		if (kret == KERN_FAILURE) {
			return EALREADY;
		}

		/* port copyout failed */
		if (kret == KERN_RESOURCE_SHORTAGE) {
			return ENOMEM;
		}

		/* some other failure */
		if (kret != KERN_SUCCESS) {
			return EINVAL;
		}

		create_params = (struct work_interval_create_params) {
			.wicp_id = create_args.wica_id,
			.wicp_port = create_args.wica_port,
			.wicp_create_flags = create_args.wica_create_flags,
		};

		if ((error = copyout(&create_params, uap->arg, sizeof(create_params)))) {
			kern_work_interval_destroy(current_thread(), create_args.wica_id);
			return error;
		}
		break;
	case WORK_INTERVAL_OPERATION_GET_FLAGS:
		if (uap->arg == USER_ADDR_NULL || uap->len < sizeof(create_params)) {
			return EINVAL;
		}

		port_name = (mach_port_name_t) uap->work_interval_id;
		if (!MACH_PORT_VALID(port_name)) {
			return EINVAL;
		}

		create_params = (struct work_interval_create_params) {
			.wicp_port = port_name
		};

		kret = kern_work_interval_get_flags_from_port(port_name, &create_params.wicp_create_flags);
		if (kret != KERN_SUCCESS) {
			return EINVAL;
		}

		if ((error = copyout(&create_params, uap->arg, sizeof(create_params)))) {
			return error;
		}
		break;
	case WORK_INTERVAL_OPERATION_SET_NAME:
		if (uap->arg == USER_ADDR_NULL || uap->len < WORK_INTERVAL_NAME_MAX) {
			return EINVAL;
		}
		port_name = (mach_port_name_t) uap->work_interval_id;
		if (!MACH_PORT_VALID(port_name)) {
			return EINVAL;
		}
		size_t wi_name_len = 0;
		char wi_name[WORK_INTERVAL_NAME_MAX];
		if ((error = copyinstr(uap->arg, wi_name, sizeof(wi_name), &wi_name_len)) != 0) {
			return error;
		}

		kret = kern_work_interval_set_name(port_name, wi_name, wi_name_len);
		if (kret != KERN_SUCCESS) {
			return EINVAL;
		}
		break;
	case WORK_INTERVAL_OPERATION_SET_WORKLOAD_ID:
		if (uap->arg == USER_ADDR_NULL ||
		    uap->len < sizeof(struct work_interval_workload_id_params)) {
			return EINVAL;
		}
		port_name = (mach_port_name_t) uap->work_interval_id;
		if (!MACH_PORT_VALID(port_name)) {
			return EINVAL;
		}
		if ((error = copyin(uap->arg, &workload_id_params,
		    sizeof(workload_id_params)))) {
			return error;
		}

		size_t wlid_name_len = 0;
		char wlid_name[WORK_INTERVAL_WORKLOAD_ID_NAME_MAX] = {};
		user_addr_t wlidp_name = CAST_USER_ADDR_T(workload_id_params.wlidp_name);
		if (wlidp_name != USER_ADDR_NULL) {
			if ((error = copyinstr(wlidp_name, wlid_name, sizeof(wlid_name),
			    &wlid_name_len)) != 0) {
				return error;
			}
		}

		workload_id_args = (struct kern_work_interval_workload_id_args) {
			.wlida_flags = workload_id_params.wlidp_flags,
			.wlida_wicreate_flags = workload_id_params.wlidp_wicreate_flags,
			.wlida_name = wlid_name,
		};

		kret = kern_work_interval_set_workload_id(port_name, &workload_id_args);
		if (kret != KERN_SUCCESS) {
			return EINVAL;
		}

		workload_id_params = (struct work_interval_workload_id_params) {
			.wlidp_flags = workload_id_args.wlida_flags,
			.wlidp_wicreate_flags = workload_id_args.wlida_wicreate_flags,
			.wlidp_syscall_mask = {
				[0] = workload_id_args.wlida_syscall_mask[0],
				[1] = workload_id_args.wlida_syscall_mask[1],
			},
		};

		if ((error = copyout(&workload_id_params, uap->arg,
		    sizeof(workload_id_params)))) {
			return error;
		}
		break;
	case WORK_INTERVAL_OPERATION_DESTROY:
		if (uap->arg != USER_ADDR_NULL || uap->work_interval_id == 0) {
			return EINVAL;
		}

		/*
		 * No privilege check, we assume a previous WORK_INTERVAL_OPERATION_CREATE
		 * operation would have allocated a work interval ID for the current
		 * thread, which the scheduler will validate.
		 */
		kret = kern_work_interval_destroy(current_thread(), uap->work_interval_id);
		if (kret != KERN_SUCCESS) {
			return EINVAL;
		}

		break;
	case WORK_INTERVAL_OPERATION_NOTIFY:
		if (uap->arg == USER_ADDR_NULL || uap->work_interval_id == 0) {
			return EINVAL;
		}

		if (uap->len < sizeof(notification)) {
			return EINVAL;
		}

		/*
		 * No privilege check, we assume a previous WORK_INTERVAL_OPERATION_CREATE
		 * operation would have allocated a work interval ID for the current
		 * thread, which the scheduler will validate.
		 */
		if ((error = copyin(uap->arg, &notification, sizeof(notification)))) {
			return error;
		}


		struct kern_work_interval_args kwi_args = {
			.work_interval_id   = uap->work_interval_id,
			.start              = notification.start,
			.finish             = notification.finish,
			.deadline           = notification.deadline,
			.next_start         = notification.next_start,
			.notify_flags       = notification.notify_flags,
			.create_flags       = notification.create_flags,
		};

		kret = kern_work_interval_notify(current_thread(), &kwi_args);
		if (kret != KERN_SUCCESS) {
			return EINVAL;
		}

		break;
	case WORK_INTERVAL_OPERATION_JOIN:
		if (uap->arg != USER_ADDR_NULL) {
			return EINVAL;
		}

		/*
		 * No privilege check, because the work interval port
		 * is a capability.
		 */
		kret = kern_work_interval_join(current_thread(),
		    (mach_port_name_t)uap->work_interval_id);
		if (kret != KERN_SUCCESS) {
			return EINVAL;
		}

		break;

	default:
		return ENOTSUP;
	}

	return error;
}
