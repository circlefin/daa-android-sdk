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

import com.circle.daa.sdk.DaaSecureRandom
import com.circle.daa.sdk.internal.authkey.Base64Url
import java.security.MessageDigest
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * The stored form of one AuthKey's add-a-device code secret: the 32 random bytes a registration
 * seals into `codeSeal`. DAA keeps the first seal while a request waits, so the device must still
 * have these bytes after a restart to show the matching code and send the secret.
 *
 * A record is `v1:<iv>:<ciphertext>` (unpadded Base64URL): AES-GCM under [key], with the associated
 * data `v1:code-secret:<alias>:<thumbprint>`. A record copied to another alias, or left over from
 * another key under the same alias, fails to decrypt, so it reads as absent. Anything malformed or
 * unauthenticated also reads as absent and is replaced: a bad record never blocks registration.
 *
 * Callers pass a non-exportable Android Keystore key (see `AndroidAuthKeyBackend`), so the record
 * stays confidential even though it sits in plain app-private storage. Nothing here logs.
 */
internal object AuthKeyCodeSecret {
    const val SIZE = 32
    private const val VERSION = "v1"
    private const val TRANSFORMATION = "AES/GCM/NoPadding"
    private const val TAG_BITS = 128
    private const val IV_BYTES = 12
    private const val SEALED_BYTES = SIZE + TAG_BITS / 8

    /** The stored secret for this key, or a new one written through [write] when none can be read. */
    fun readOrCreate(
        stored: String?,
        alias: String,
        thumbprint: String,
        key: SecretKey,
        write: (String) -> Unit,
    ): ByteArray =
        decode(stored, alias, thumbprint, key)
            ?: DaaSecureRandom.bytes(SIZE).also { write(encode(it, alias, thumbprint, key)) }

    /** Whether [stored] holds exactly [secret] for this key. Constant-time in the secret's bytes. */
    fun matches(
        stored: String?,
        alias: String,
        thumbprint: String,
        key: SecretKey,
        secret: ByteArray,
    ): Boolean = decode(stored, alias, thumbprint, key)?.let { MessageDigest.isEqual(it, secret) } ?: false

    fun encode(
        secret: ByteArray,
        alias: String,
        thumbprint: String,
        key: SecretKey,
    ): String {
        require(secret.size == SIZE)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        // No IV is passed: the provider generates a fresh random one (the Keystore requires that).
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD(associatedData(alias, thumbprint))
        val sealed = cipher.doFinal(secret)
        return "$VERSION:${Base64Url.encode(cipher.iv)}:${Base64Url.encode(sealed)}"
    }

    /**
     * The secret in [stored] for this key, or `null` when there is no record or it is not one this
     * key wrote: malformed, another version, another alias or key, or tampered with. Only those
     * read as absent: the shape is checked before any cipher call, and after it only a failed
     * authentication tag means "not ours". Any other cipher failure throws, including the
     * Keystore's operational errors, so a valid record is never replaced because the Keystore
     * failed once.
     */
    fun decode(
        stored: String?,
        alias: String,
        thumbprint: String,
        key: SecretKey,
    ): ByteArray? {
        val fields = stored?.split(':') ?: return null
        if (fields.size != 3 || fields[0] != VERSION) return null
        val iv = Base64Url.decode(fields[1])?.takeIf { it.size == IV_BYTES } ?: return null
        val sealed = Base64Url.decode(fields[2])?.takeIf { it.size == SEALED_BYTES } ?: return null
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(TAG_BITS, iv))
        cipher.updateAAD(associatedData(alias, thumbprint))
        return try {
            cipher.doFinal(sealed)
        } catch (_: AEADBadTagException) {
            null
        }
    }

    private fun associatedData(
        alias: String,
        thumbprint: String,
    ): ByteArray = "$VERSION:code-secret:$alias:$thumbprint".toByteArray(Charsets.US_ASCII)
}
