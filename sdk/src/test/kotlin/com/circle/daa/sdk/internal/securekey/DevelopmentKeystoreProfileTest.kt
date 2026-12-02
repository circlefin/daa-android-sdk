/*
 * Copyright (c) 2026, Circle Internet Group, Inc. All rights reserved.
 *
 * SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package com.circle.daa.sdk.internal.securekey

import android.security.keystore.KeyProperties
import com.circle.daa.sdk.DaaEnvironment
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

/**
 * The development Keystore profile accepts a software-tier AuthKey only for a debuggable app on an emulator in
 * Sandbox. Each test leaves exactly one condition unmet, so a gate that ignored that condition would fail here.
 */
class DevelopmentKeystoreProfileTest {
    @Test
    fun `applies to a debuggable app on an emulator in sandbox`() {
        assertTrue(isDevelopmentKeystoreAllowed(appDebuggable = true, hardware = "ranchu", DaaEnvironment.Sandbox))
        assertTrue(isDevelopmentKeystoreAllowed(appDebuggable = true, hardware = "goldfish", DaaEnvironment.Sandbox))
    }

    @Test
    fun `never applies to production`() {
        assertFalse(isDevelopmentKeystoreAllowed(appDebuggable = true, hardware = "ranchu", DaaEnvironment.Production))
    }

    @Test
    fun `never applies to a release build`() {
        assertFalse(isDevelopmentKeystoreAllowed(appDebuggable = false, hardware = "ranchu", DaaEnvironment.Sandbox))
    }

    @Test
    fun `never applies to a physical device, even in a debug build`() {
        for (hardware in listOf("qcom", "tensor", "mt6789", "exynos2400", "", "Ranchu", "ranchu ")) {
            assertFalse(
                isDevelopmentKeystoreAllowed(appDebuggable = true, hardware = hardware, DaaEnvironment.Sandbox),
                "hardware=\"$hardware\"",
            )
        }
    }

    @Test
    fun `adds only the software level and only under the profile`() {
        assertTrue(isAcceptedSecurityLevel(KeyProperties.SECURITY_LEVEL_SOFTWARE, developmentKeystore = true))
        assertFalse(isAcceptedSecurityLevel(KeyProperties.SECURITY_LEVEL_SOFTWARE, developmentKeystore = false))
    }

    @Test
    fun `still refuses unknown and untaught levels under the profile`() {
        // The profile admits SOFTWARE because that is what an emulator reports. It is not a general bypass:
        // a level that cannot be confirmed or that this code has never seen still fails closed.
        assertFalse(isAcceptedSecurityLevel(KeyProperties.SECURITY_LEVEL_UNKNOWN, developmentKeystore = true))
        assertFalse(isAcceptedSecurityLevel(99, developmentKeystore = true))
        assertFalse(isAcceptedSecurityLevel(Int.MAX_VALUE, developmentKeystore = true))
    }

    @Test
    fun `keeps every hardware level either way`() {
        for (developmentKeystore in listOf(true, false)) {
            assertTrue(isAcceptedSecurityLevel(KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT, developmentKeystore))
            assertTrue(isAcceptedSecurityLevel(KeyProperties.SECURITY_LEVEL_STRONGBOX, developmentKeystore))
            assertTrue(isAcceptedSecurityLevel(KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE, developmentKeystore))
        }
    }

    @Test
    fun `below API 31 accepts either hardware bit only under the profile`() {
        assertTrue(isAcceptedSecureHardwareBit(insideSecureHardware = true, developmentKeystore = false))
        assertFalse(isAcceptedSecureHardwareBit(insideSecureHardware = false, developmentKeystore = false))
        assertTrue(isAcceptedSecureHardwareBit(insideSecureHardware = true, developmentKeystore = true))
        assertTrue(isAcceptedSecureHardwareBit(insideSecureHardware = false, developmentKeystore = true))
    }
}
