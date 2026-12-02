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

import com.circle.daa.sdk.internal.authkey.Base64Url
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertNotEquals
import org.junit.jupiter.api.Assertions.assertNull
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.security.GeneralSecurityException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * The Keystore AES key is replaced by a software AES key here; the record format, the binding to
 * alias and thumbprint, and the replace-don't-fail rule are what these tests pin. The Keystore
 * path itself runs in `AndroidAuthKeyBackendTest`.
 */
class AuthKeyCodeSecretTest {
    private val alias = "com.circle.daa.authkey.v1.app.sandbox.0f6a3c1e-8b2d-4e5f-9a7b-1c2d3e4f5a6b"
    private val otherAlias = "com.circle.daa.authkey.v1.app.sandbox.7d9e8f10-2a3b-4c5d-8e9f-a0b1c2d3e4f5"
    private val thumbprint = "A".repeat(43)
    private val otherThumbprint = "B".repeat(43)
    private val key = aesKey()

    /** The record store the backend keeps in no-backup storage. */
    private var stored: String? = null

    private fun readOrCreate(
        thumbprint: String = this.thumbprint,
        alias: String = this.alias,
        key: SecretKey = this.key,
    ): ByteArray = AuthKeyCodeSecret.readOrCreate(stored, alias, thumbprint, key) { stored = it }

    @Test
    fun `creates 32 bytes once and reads the same bytes back after a restart`() {
        val first = readOrCreate()
        val record = stored

        assertEquals(AuthKeyCodeSecret.SIZE, first.size)
        // A restart: nothing in memory, only the stored record and the Keystore key.
        assertArrayEquals(first, readOrCreate())
        assertEquals(record, stored)
    }

    @Test
    fun `matches only the stored secret`() {
        val secret = readOrCreate()
        val different = secret.copyOf().also { it[0] = (it[0] + 1).toByte() }

        assertTrue(AuthKeyCodeSecret.matches(stored, alias, thumbprint, key, secret))
        assertFalse(AuthKeyCodeSecret.matches(stored, alias, thumbprint, key, different))
        assertFalse(AuthKeyCodeSecret.matches(stored, alias, thumbprint, key, ByteArray(0)))
        assertFalse(AuthKeyCodeSecret.matches(null, alias, thumbprint, key, secret))
    }

    @Test
    fun `a record for another key, alias, or encryption key is replaced`() {
        val original = readOrCreate()
        val record = stored

        listOf(
            { readOrCreate(thumbprint = otherThumbprint) },
            { readOrCreate(alias = otherAlias) },
            { readOrCreate(key = aesKey()) },
        ).forEach { read ->
            stored = record
            val replacement = read()
            assertFalse(original.contentEquals(replacement))
            assertNotEquals(record, stored)
        }
    }

    @Test
    fun `a corrupt or unknown record is replaced, not an error`() {
        readOrCreate()
        val (_, iv, sealed) = stored!!.split(':')
        val tampered = Base64Url.decode(sealed)!!.also { it[0] = (it[0].toInt() xor 1).toByte() }

        listOf(
            "",
            "not a record",
            "v2:$iv:$sealed",
            "v1:$iv",
            "v1:$iv:$sealed:extra",
            "v1:!!:$sealed",
            // A 16-byte IV is not one this SDK writes.
            "v1:${Base64Url.encode(ByteArray(16))}:$sealed",
            "v1:$iv:${Base64Url.encode(tampered)}",
            "v1:$iv:${sealed.dropLast(4)}",
            // Ciphertext one byte short of, or past, a 32-byte secret plus its 16-byte tag.
            "v1:$iv:${Base64Url.encode(Base64Url.decode(sealed)!!.copyOf(47))}",
            "v1:$iv:${Base64Url.encode(Base64Url.decode(sealed)!!.copyOf(49))}",
        ).forEach { corrupt ->
            assertNull(AuthKeyCodeSecret.decode(corrupt, alias, thumbprint, key), corrupt)
            stored = corrupt
            val replacement = readOrCreate()
            assertEquals(AuthKeyCodeSecret.SIZE, replacement.size)
            assertArrayEquals(replacement, AuthKeyCodeSecret.decode(stored, alias, thumbprint, key))
        }
    }

    @Test
    fun `a record holding a secret of the wrong length reads as absent`() {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.ENCRYPT_MODE, key)
        cipher.updateAAD("v1:code-secret:$alias:$thumbprint".toByteArray(Charsets.US_ASCII))
        val sealed = cipher.doFinal(ByteArray(16))
        val record = "v1:${Base64Url.encode(cipher.iv)}:${Base64Url.encode(sealed)}"

        assertNull(AuthKeyCodeSecret.decode(record, alias, thumbprint, key))
    }

    @Test
    fun `a cipher failure throws and never replaces a valid record`() {
        val secret = readOrCreate()
        val record = stored
        // Stands in for a Keystore operational error: the cipher refuses to initialize. Before the
        // fix this read as "absent", and readOrCreate overwrote the valid record with new bytes.
        val failingKey = SecretKeySpec(ByteArray(32), "HmacSHA256")
        var writes = 0

        assertThrows(GeneralSecurityException::class.java) {
            AuthKeyCodeSecret.readOrCreate(record, alias, thumbprint, failingKey) { writes++ }
        }
        assertThrows(GeneralSecurityException::class.java) {
            AuthKeyCodeSecret.matches(record, alias, thumbprint, failingKey, secret)
        }

        assertEquals(0, writes)
        assertEquals(record, stored)
        assertArrayEquals(secret, readOrCreate())
    }

    @Test
    fun `each record uses a fresh IV`() {
        val secret = ByteArray(AuthKeyCodeSecret.SIZE) { it.toByte() }

        assertNotEquals(
            AuthKeyCodeSecret.encode(secret, alias, thumbprint, key),
            AuthKeyCodeSecret.encode(secret, alias, thumbprint, key),
        )
    }

    private fun aesKey(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
}
