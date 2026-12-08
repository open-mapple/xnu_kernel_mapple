/*
 * Copyright (c) 1998-2012 Apple Inc. All rights reserved.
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
/*
 * NOTICE: This file was modified by SPARTA, Inc. in 2005 to introduce
 * support for mandatory and extensible security protections.  This notice
 * is included in support of clause 2.2 (b) of the Apple Public License,
 * Version 2.0.
 */

#if __has_include("KernelConfigTables.board.h")
#include "KernelConfigTables.board.h"
#else
#define MAPPLE_BOARD_KERNEL_CONFIG_TABLES ""
#endif

const char * gIOKernelConfigTables =
    "("
#if defined(MAPPLE_PLATFORM)
    "   {"
    "     'IOClass'         = MapplePlatformExpert;"
    "     'IOProviderClass' = IOPlatformExpertDevice;"
    "     'IONameMatch'     = 'mapple,platform';"
    "     'IOProbeScore'    = 10000:32;"
    "   },"
    "   {"
    "     'IOClass'         = MappleCPU;"
    "     'IOProviderClass' = IOPlatformDevice;"
    "     'IONameMatch'     = 'qcom,kryo470';"
    "     'IOProbeScore'    = 10000:32;"
    "   },"
    "   {"
    "     'IOClass'         = AppleKeyStore;"
    "     'IOProviderClass' = IOResources;"
    "     'IOMatchCategory' = AppleKeyStore;"
    "   },"
    "   {"
    "     'IOClass'         = AppleCredentialManager;"
    "     'IOProviderClass' = IOResources;"
    "     'IOMatchCategory' = AppleCredentialManager;"
    "   },"
    "   {"
    "     'IOClass'         = IOWatchdog;"
    "     'IOProviderClass' = IOResources;"
    "     'IOMatchCategory' = IOWatchdog;"
    "   },"
    "   {"
    "     'IOClass'         = AppleMobileFileIntegrity;"
    "     'IOProviderClass' = IOResources;"
    "     'IOMatchCategory' = AppleMobileFileIntegrity;"
    "   },"
    "   {"
    "     'IOClass'         = IOCoreSurfaceRoot;"
    "     'IOProviderClass' = IOResources;"
    "     'IOMatchCategory' = IOCoreSurfaceRoot;"
    "   },"
    "   {"
    "     'IOClass'         = MappleGIC;"
    "     'IOProviderClass' = IOPlatformDevice;"
    "     'IONameMatch'     = 'arm,gic-v3';"
    "   },"
    "   {"
    "     'IOClass'         = AppleM2ScalerCSCDriver;"
    "     'IOProviderClass' = IOResources;"
    "     'IOMatchCategory' = AppleM2ScalerCSCDriver;"
    "   },"
    "   {"
    "     'IOClass'         = MappleHIDButtons;"
    "     'IOProviderClass' = IOResources;"
    "     'IOMatchCategory' = MappleHIDButtons;"
    "   },"
    "   {"
    "     'IOClass'         = MappleHIDTouch;"
    "     'IOProviderClass' = IOResources;"
    "     'IOMatchCategory' = MappleHIDTouch;"
    "   },"
    "   {"
    "     'IOClass'           = IOHIDResource;"
    "     'IOProviderClass'   = IOResources;"
    "     'IOResourceMatch'   = IOBSD;"
    "     'IOMatchCategory'   = IOHIDResource;"
    "     'IOUserClientClass' = IOHIDResourceDeviceUserClient;"
    "   },"
    "   {"
    "     'IOClass'            = MappleHIDKeyboard;"
    "     'IOProviderClass'    = IOHIDInterface;"
    "     'DeviceUsagePairs'   = ({ 'DeviceUsagePage' = 1:32; 'DeviceUsage' = 6:32; },"
    "                             { 'DeviceUsagePage' = 1:32; 'DeviceUsage' = 7:32; });"
    "     'HIDDefaultBehavior' = '';"
    "   },"
#endif
    MAPPLE_BOARD_KERNEL_CONFIG_TABLES
    "   {"
    "     'IOClass'         = IOPanicPlatform;"
    "     'IOProviderClass' = IOPlatformExpertDevice;"
    "     'IOProbeScore'    = 0:32;"
    "   },"
    "   {"
    "     'IOClass'         = IOExclaveProxy;"
    "     'IOProviderClass' = IOService;"
    "     'IOExclaveProxy'  = 1:32;"
    "   }"
    ")";
