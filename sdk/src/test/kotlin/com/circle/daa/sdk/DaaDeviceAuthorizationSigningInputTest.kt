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

package com.circle.daa.sdk

import com.circle.daa.sdk.internal.authkey.Base64Url
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertFalse
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test
import java.lang.reflect.InvocationTargetException
import java.security.MessageDigest
import java.time.Instant

class DaaDeviceAuthorizationSigningInputTest {
    @Test
    fun `accepts the complete social login v1 profile and preserves exact bytes`() {
        val now = Instant.now().epochSecond
        val bytes = signingInput(completePayload(iat = now - 1, exp = now + 299))

        val input = DaaDeviceAuthorizationSigningInput(bytes)

        assertArrayEquals(bytes, input.signingBytesAt(now))
    }

    @Test
    fun `accepts the bodyless get device context v1 profile`() {
        assertTrue(
            DaaDeviceAuthorizationSigningInputValidator.valid(
                signingInput(contextPayload()),
                TEST_NOW,
            ),
        )
    }

    @Test
    fun `accepts all seven registry operations with literal paths`() {
        val payloads =
            listOf(
                completePayload(),
                contextPayload(),
                postPayload("create_account", "/v1/accounts"),
                postPayload("transfer", "/v1/accounts/transfers"),
                postPayload("withdrawal", "/v1/accounts/withdrawals"),
                postPayload("contract_execution", "/v1/accounts/contractExecutions"),
                registerDeviceKeyPayload(),
            )

        assertTrue(completePayload().contains("\"canonical_path\":\"/v1/accounts/auth/sessions\""))
        assertTrue(contextPayload().contains("\"canonical_path\":\"/v1/accounts/auth/context\""))
        payloads.forEach { payload ->
            assertTrue(
                DaaDeviceAuthorizationSigningInputValidator.valid(signingInput(payload), TEST_NOW),
                payload,
            )
        }
    }

    @Test
    fun `rejects a contract execution input with the wrong path method or idempotency key`() {
        val contractExecution = postPayload("contract_execution", "/v1/accounts/contractExecutions")
        val cases =
            listOf(
                contractExecution.replace("/v1/accounts/contractExecutions", "/v1/accounts/transfers"),
                contractExecution.replace("/v1/accounts/contractExecutions", "/v1/accounts/contractexecutions"),
                contractExecution.replace("/v1/accounts/contractExecutions", "/v1/accounts/contractExecutions/"),
                postPayload("contract_execution", "/v1/accounts/contract%45xecutions"),
                postPayload("transfer", "/v1/accounts/contractExecutions"),
                contractExecution.replace("\"method\":\"POST\"", "\"method\":\"GET\""),
                contractExecution.replace("\"idempotency_key\":\"$IDEMPOTENCY_KEY\",", ""),
                contractExecution.replace(IDEMPOTENCY_KEY, "not-a-uuid"),
            )

        cases.forEach { payload ->
            assertEquals(
                DaaSecureKeyError.InvalidSigningInput,
                DaaDeviceAuthorizationSigningInputValidator.error(signingInput(payload), TEST_NOW),
                payload,
            )
        }
    }

    @Test
    fun `rejects a device key registration outside the typed key route at schema version 3`() {
        val registerDeviceKey = registerDeviceKeyPayload()
        val cases =
            listOf(
                postPayload("register_device_key", "/v1/accounts/auth/deviceKeyRegistration"),
                postPayload("register_device_key", "/v1/accounts/auth/deviceKeyRegistration", schemaVersion = 3),
                postPayload("register_device_key", KEYS_PATH),
                postPayload("register_device_key", KEYS_PATH, schemaVersion = 2),
                registerDeviceKey.replace("\"schema_version\":3", "\"schema_version\":\"3\""),
                registerDeviceKey.replace("\"schema_version\":3", "\"schema_version\":3.5"),
                registerDeviceKey.replace(KEYS_PATH, "/v1/accounts/auth/keys/"),
                registerDeviceKey.replace(KEYS_PATH, "/v1/accounts/auth/Keys"),
                postPayload("register_device_key", "/v1/accounts/auth/%6Beys", schemaVersion = 3),
                postPayload("register_passkey", KEYS_PATH, schemaVersion = 3),
                postPayload("transfer", KEYS_PATH, schemaVersion = 3),
                postPayload("transfer", KEYS_PATH),
                registerDeviceKey.replace("\"method\":\"POST\"", "\"method\":\"GET\""),
                registerDeviceKey.replace("\"idempotency_key\":\"$IDEMPOTENCY_KEY\",", ""),
                registerDeviceKey.replace(IDEMPOTENCY_KEY, "not-a-uuid"),
                registerDeviceKey.replace(Base64Url.encode(ByteArray(32)), Base64Url.encode(ByteArray(31))),
            )

        cases.forEach { payload ->
            assertEquals(
                DaaSecureKeyError.InvalidSigningInput,
                DaaDeviceAuthorizationSigningInputValidator.error(signingInput(payload), TEST_NOW),
                payload,
            )
        }
    }

    @Test
    fun `rejects a social sessions path outside the operation registry`() {
        assertEquals(
            DaaSecureKeyError.InvalidSigningInput,
            DaaDeviceAuthorizationSigningInputValidator.error(
                signingInput(postPayload("complete_social_login", "/v1/accounts/auth/social/sessions")),
                TEST_NOW,
            ),
        )
    }

    @Test
    fun `permits pending registration for enrollment operations`() {
        val now = Instant.now().epochSecond

        assertTrue(
            DaaDeviceAuthorizationSigningInput(
                signingInput(completePayload(iat = now - 1, exp = now + 299)),
            ).permitsPendingRegistration,
        )
        assertTrue(
            DaaDeviceAuthorizationSigningInput(
                signingInput(registerDeviceKeyPayload(iat = now - 1, exp = now + 299)),
            ).permitsPendingRegistration,
        )
        listOf(
            contextPayload(iat = now - 1, exp = now + 299),
            postPayload("create_account", "/v1/accounts", iat = now - 1, exp = now + 299),
            postPayload("transfer", "/v1/accounts/transfers", iat = now - 1, exp = now + 299),
            postPayload("withdrawal", "/v1/accounts/withdrawals", iat = now - 1, exp = now + 299),
            postPayload("contract_execution", "/v1/accounts/contractExecutions", iat = now - 1, exp = now + 299),
        ).forEach { payload ->
            assertFalse(
                DaaDeviceAuthorizationSigningInput(signingInput(payload)).permitsPendingRegistration,
                payload,
            )
        }
    }

    @Test
    fun `rejects malformed compact input at construction`() {
        val error =
            assertThrows(DaaSecureKeyException::class.java) {
                DaaDeviceAuthorizationSigningInput("not-a-jws".toByteArray())
            }

        assertEquals(DaaSecureKeyError.InvalidSigningInput, error.error)
    }

    @Test
    fun `rejects operation substitutions and mismatched operation fields`() {
        val cases =
            listOf(
                completePayload().replace("complete_social_login", "get_device_context"),
                completePayload().replace("/v1/accounts/auth/sessions", "/v1/accounts/auth/context"),
                completePayload().replace("/v1/accounts/auth/sessions", "/v1/accounts/auth/social/sessions"),
                completePayload().replace("\"method\":\"POST\"", "\"method\":\"GET\""),
                completePayload().replace("\"schema_version\":1", "\"schema_version\":2"),
                completePayload().replace("\"schema_version\":1", "\"schema_version\":\"1\""),
                completePayload().replace("\"schema_version\":1", "\"schema_version\":1.5"),
                completePayload().replace("circle-digital-asset-accounts", "circle-wallets"),
                contextPayload().replace("/v1/accounts/auth/context", "/v1/accounts/auth/social/sessions"),
                contextPayload().replace("\"method\":\"GET\"", "\"method\":\"POST\""),
                contextPayload().replace(
                    "\"body_sha256\":\"${emptyBodyDigest()}\"",
                    "\"body_sha256\":\"${Base64Url.encode(ByteArray(32))}\"",
                ),
            )

        cases.forEach { payload ->
            assertEquals(
                DaaSecureKeyError.InvalidSigningInput,
                DaaDeviceAuthorizationSigningInputValidator.error(signingInput(payload), TEST_NOW),
                payload,
            )
        }
    }

    @Test
    fun `requires a UUID idempotency key only for complete social login`() {
        val cases =
            listOf(
                completePayload().replace("\"idempotency_key\":\"$IDEMPOTENCY_KEY\",", ""),
                completePayload().replace(IDEMPOTENCY_KEY, "not-a-uuid"),
                contextPayload().dropLast(1) + ",\"idempotency_key\":\"$IDEMPOTENCY_KEY\"}",
            )

        cases.forEach { payload ->
            assertEquals(
                DaaSecureKeyError.InvalidSigningInput,
                DaaDeviceAuthorizationSigningInputValidator.error(signingInput(payload), TEST_NOW),
                payload,
            )
        }
    }

    @Test
    fun `rejects malformed header unknown claims and expiry`() {
        val cases =
            listOf(
                signingInput(
                    completePayload(),
                    "{\"alg\":\"RS256\",\"kid\":\"key-1\",\"typ\":\"aw-device-authorization+jws\"}",
                ),
                signingInput(
                    completePayload(),
                    "{\"alg\":\"ES256\",\"kid\":\"\",\"typ\":\"aw-device-authorization+jws\"}",
                ),
                signingInput(
                    completePayload(),
                    "{\"alg\":\"ES256\",\"kid\":\"key-1\",\"typ\":\"JWT\"}",
                ),
                signingInput(
                    completePayload(),
                    "{\"alg\":\"ES256\",\"kid\":\"key-1\",\"typ\":\"aw-device-authorization+jws\",\"x\":1}",
                ),
                signingInput(completePayload().dropLast(1) + ",\"unexpected\":true}"),
                signingInput(completePayload(iat = TEST_NOW + 61)),
                signingInput(completePayload(iat = 0)),
                signingInput(completePayload(exp = TEST_NOW + 300)),
            )

        cases.forEach { input ->
            assertEquals(
                DaaSecureKeyError.InvalidSigningInput,
                DaaDeviceAuthorizationSigningInputValidator.error(input, TEST_NOW),
            )
        }
        assertEquals(
            DaaSecureKeyError.SigningInputExpired,
            DaaDeviceAuthorizationSigningInputValidator.error(
                signingInput(completePayload(iat = TEST_NOW - 361, exp = TEST_NOW - 61)),
                TEST_NOW,
            ),
        )
    }

    @Test
    fun `rejects a duplicated top-level key even when the last value alone would validate`() {
        val duplicatedPayloadKey = contextPayload().dropLast(1) + ",\"discriminator\":\"get_device_context\"}"
        val duplicatedHeaderKey =
            signingInput(
                contextPayload(),
                "{\"alg\":\"ES256\",\"kid\":\"key-1\",\"typ\":\"aw-device-authorization+jws\",\"kid\":\"key-1\"}",
            )

        assertEquals(
            DaaSecureKeyError.InvalidSigningInput,
            DaaDeviceAuthorizationSigningInputValidator.error(signingInput(duplicatedPayloadKey), TEST_NOW),
        )
        assertEquals(
            DaaSecureKeyError.InvalidSigningInput,
            DaaDeviceAuthorizationSigningInputValidator.error(duplicatedHeaderKey, TEST_NOW),
        )
    }

    /**
     * Known-answer vector shared with the iOS SDK (`DeviceApprovalTests`): thumbprint 0x01 x 32,
     * codeNonce 0x02 x 32 and codeSecret 0x03 x 32 seal to [CODE_SEAL] and produce `032286`.
     * Pins the domain tags, byte order and truncation, so the two platforms can't drift.
     */
    @Test
    fun `approval derives the code shared with the iOS vector`() {
        val body = approvalBody()

        val input = approvalInput(body)

        assertTrue(body.contains("\"codeSeal\":\"$CODE_SEAL\""))
        assertEquals("032286", input.promptMatchingCode)
        assertEquals(DaaDeviceAuthorizationSigningInputValidator.APPROVE_DEVICE, input.operation)
    }

    @Test
    fun `approval refuses a typed code that differs from the derived code`() {
        // Only ASCII spaces and dashes are ignored: fullwidth digits, other separators and
        // short codes are not the code. Same list as the iOS SDK.
        listOf("032287", "032 287", "32286", "", " - ", "032_286", "\uFF1032286").forEach { typed ->
            assertRejected(DaaSecureKeyError.MatchingCodeMismatch, typed) {
                approvalInput(approvalBody(), enteredCode = typed)
            }
        }
    }

    @Test
    fun `approval ignores spaces and dashes in the typed code`() {
        listOf("032 286", "032-286", " 032286 ", "0-3 2-2 8-6").forEach { typed ->
            assertEquals("032286", approvalInput(approvalBody(), enteredCode = typed).promptMatchingCode, typed)
        }
    }

    @Test
    fun `approval refuses a body that names the approved key authKeyId`() {
        val renamed = approvalBody().replace("\"targetAuthKeyId\"", "\"authKeyId\"")
        val both = approvalBody().replace("{", "{\"authKeyId\":\"$TARGET_AUTH_KEY_ID\",")

        listOf(renamed, both).forEach { body -> assertInvalidApproval(body) }
    }

    @Test
    fun `approval refuses malformed bodies`() {
        val otherSeal = Base64Url.encode(sha256(SEAL_TAG, ByteArray(32) { 0x09 }, CODE_SECRET))
        listOf(
            "extra" to "x",
            "codeNonce" to null,
            "requestId" to "not-a-uuid",
            "targetAuthKeyId" to "3c8e0000",
            "idempotencyKey" to "11111111-1111-4111-8111-111111111111",
            "publicKeyThumbprint" to Base64Url.encode(ByteArray(31) { 0x01 }),
            "codeNonce" to "not base64url!",
            "codeNonce" to Base64Url.encode(ByteArray(33) { 0x02 }),
            "codeSeal" to otherSeal,
            "codeSeal" to Base64Url.encode(ByteArray(31) { 0x05 }),
        ).forEach { (field, value) -> assertInvalidApproval(approvalBody(field to value)) }
    }

    @Test
    fun `approval refuses a duplicated body member`() {
        val body = approvalBody().replace("{", "{\"requestId\":\"bbbbbbbb-0000-4000-8000-000000000000\",")

        assertInvalidApproval(body)
    }

    @Test
    fun `approval refuses a code secret that does not fit the seal`() {
        listOf(ByteArray(32) { 0x04 }, ByteArray(31) { 0x03 }, ByteArray(33) { 0x03 }).forEach { secret ->
            assertRejected(DaaSecureKeyError.InvalidSigningInput, secret.size.toString()) {
                approvalInput(approvalBody(), codeSecret = secret)
            }
        }
    }

    @Test
    fun `approval refuses a body other than the one the input signs`() {
        val signed = approvalBody()
        val sent = approvalBody("requestId" to "aaaaaaaa-0000-4000-8000-000000000000")

        assertRejected(DaaSecureKeyError.InvalidSigningInput) { approvalInput(sent, signedBody = signed) }
    }

    @Test
    fun `approve device cannot be signed from exact bytes alone`() {
        val bytes = signingInput(approvalPayload(approvalBody().toByteArray()))

        assertRejected(DaaSecureKeyError.InvalidSigningInput) { DaaDeviceAuthorizationSigningInput(bytes) }
    }

    /**
     * Kotlin emits a public synthetic constructor for the companion's call to the private one.
     * Reflection can call it, so it must not take a ready-made code and must run the same checks.
     */
    @Test
    fun `no constructor takes a ready-made code or skips the approval checks`() {
        val constructors = DaaDeviceAuthorizationSigningInput::class.java.declaredConstructors
        constructors.forEach { constructor ->
            assertFalse(String::class.java in constructor.parameterTypes, constructor.toString())
        }

        val checkClass = Class.forName("com.circle.daa.sdk.DeviceApprovalCheck")
        val wrongCode =
            checkClass.declaredConstructors.single().run {
                isAccessible = true
                newInstance(approvalBody().toByteArray(), CODE_SECRET, "000000")
            }
        val synthetic = constructors.single { it.isSynthetic }
        val bytes = signingInput(approvalPayload(approvalBody().toByteArray()))

        listOf(
            arrayOf<Any?>(bytes, null, null) to DaaSecureKeyError.InvalidSigningInput,
            arrayOf<Any?>(bytes, wrongCode, null) to DaaSecureKeyError.MatchingCodeMismatch,
        ).forEach { (arguments, expected) ->
            val thrown = assertThrows(InvocationTargetException::class.java) { synthetic.newInstance(*arguments) }
            assertEquals(expected, (thrown.cause as DaaSecureKeyException).error)
        }
    }

    @Test
    fun `approval initializer refuses other operations`() {
        val body = approvalBody().toByteArray()
        val deny = signingInput(approvalPayload(body, "deny_device", "/v1/accounts/auth/deviceApprovals/deny"))

        assertRejected(DaaSecureKeyError.InvalidSigningInput) {
            DaaDeviceAuthorizationSigningInput.forDeviceApproval(deny, body, CODE_SECRET, "032286")
        }
    }

    @Test
    fun `deny device signs from exact bytes with no code`() {
        val bytes = signingInput(approvalPayload(ByteArray(0), "deny_device", "/v1/accounts/auth/deviceApprovals/deny"))

        val input = DaaDeviceAuthorizationSigningInput(bytes)

        assertEquals(DaaDeviceAuthorizationSigningInputValidator.DENY_DEVICE, input.operation)
        assertEquals(null, input.promptMatchingCode)
    }

    @Test
    fun `approve and deny are refused on the wrong route`() {
        listOf(
            postPayload("approve_device", "/v1/accounts/auth/deviceApprovals/deny"),
            postPayload("deny_device", "/v1/accounts/auth/deviceApprovals"),
        ).forEach { payload ->
            assertFalse(DaaDeviceAuthorizationSigningInputValidator.valid(signingInput(payload), TEST_NOW), payload)
        }
    }

    private fun assertInvalidApproval(body: String) =
        assertRejected(DaaSecureKeyError.InvalidSigningInput, body) { approvalInput(body) }

    private fun assertRejected(
        expected: DaaSecureKeyError,
        message: String = "",
        block: () -> Unit,
    ) {
        val error = assertThrows(DaaSecureKeyException::class.java) { block() }
        assertEquals(expected, error.error, message)
    }

    private fun approvalInput(
        body: String,
        signedBody: String = body,
        codeSecret: ByteArray = CODE_SECRET,
        enteredCode: String = "032286",
    ): DaaDeviceAuthorizationSigningInput =
        DaaDeviceAuthorizationSigningInput.forDeviceApproval(
            signingInput(approvalPayload(signedBody.toByteArray())),
            body.toByteArray(),
            codeSecret,
            enteredCode,
        )

    private fun approvalPayload(
        body: ByteArray,
        discriminator: String = "approve_device",
        path: String = "/v1/accounts/auth/deviceApprovals",
    ): String {
        val now = Instant.now().epochSecond
        return "{\"aud\":\"circle-digital-asset-accounts\"," +
            "\"body_sha256\":\"${Base64Url.encode(sha256(body))}\"," +
            "\"canonical_path\":\"$path\",\"discriminator\":\"$discriminator\"," +
            "\"exp\":${now + 299},\"iat\":${now - 1},\"idempotency_key\":\"$IDEMPOTENCY_KEY\"," +
            "\"jti\":\"$JTI\",\"method\":\"POST\",\"schema_version\":1}"
    }

    /** The approval body; each override replaces one member, and a null value drops it. */
    private fun approvalBody(vararg overrides: Pair<String, String?>): String {
        val members =
            linkedMapOf<String, String?>(
                "requestId" to REQUEST_ID,
                "targetAuthKeyId" to TARGET_AUTH_KEY_ID,
                "publicKeyThumbprint" to Base64Url.encode(ByteArray(32) { 0x01 }),
                "codeSeal" to CODE_SEAL,
                "codeNonce" to Base64Url.encode(ByteArray(32) { 0x02 }),
                "idempotencyKey" to IDEMPOTENCY_KEY,
            )
        overrides.forEach { (name, value) -> members[name] = value }
        return members.entries
            .filter { it.value != null }
            .joinToString(",", "{", "}") { (name, value) -> "\"$name\":\"$value\"" }
    }

    private fun sha256(vararg values: ByteArray): ByteArray =
        MessageDigest.getInstance("SHA-256").run {
            values.forEach { update(it) }
            digest()
        }

    private fun signingInput(
        payload: String,
        header: String = "{\"alg\":\"ES256\",\"kid\":\"key-1\",\"typ\":\"aw-device-authorization+jws\"}",
    ): ByteArray = "${Base64Url.encode(header.toByteArray())}.${Base64Url.encode(payload.toByteArray())}".toByteArray()

    private fun completePayload(
        iat: Long = TEST_NOW - 1,
        exp: Long = TEST_NOW + 299,
    ): String =
        "{\"aud\":\"circle-digital-asset-accounts\",\"body_sha256\":\"${Base64Url.encode(ByteArray(32))}\"," +
            "\"canonical_path\":\"/v1/accounts/auth/sessions\",\"discriminator\":\"complete_social_login\"," +
            "\"exp\":$exp,\"iat\":$iat,\"idempotency_key\":\"$IDEMPOTENCY_KEY\"," +
            "\"jti\":\"$JTI\",\"method\":\"POST\",\"schema_version\":1}"

    private fun postPayload(
        discriminator: String,
        path: String,
        iat: Long = TEST_NOW - 1,
        exp: Long = TEST_NOW + 299,
        schemaVersion: Int = 1,
    ): String =
        "{\"aud\":\"circle-digital-asset-accounts\",\"body_sha256\":\"${Base64Url.encode(ByteArray(32))}\"," +
            "\"canonical_path\":\"$path\",\"discriminator\":\"$discriminator\"," +
            "\"exp\":$exp,\"iat\":$iat,\"idempotency_key\":\"$IDEMPOTENCY_KEY\"," +
            "\"jti\":\"$JTI\",\"method\":\"POST\",\"schema_version\":$schemaVersion}"

    private fun registerDeviceKeyPayload(
        iat: Long = TEST_NOW - 1,
        exp: Long = TEST_NOW + 299,
    ): String = postPayload("register_device_key", KEYS_PATH, iat = iat, exp = exp, schemaVersion = 3)

    private fun contextPayload(
        iat: Long = TEST_NOW - 1,
        exp: Long = TEST_NOW + 299,
    ): String =
        "{\"aud\":\"circle-digital-asset-accounts\",\"body_sha256\":\"${emptyBodyDigest()}\"," +
            "\"canonical_path\":\"/v1/accounts/auth/context\",\"discriminator\":\"get_device_context\"," +
            "\"exp\":$exp,\"iat\":$iat,\"jti\":\"$JTI\"," +
            "\"method\":\"GET\",\"schema_version\":1}"

    private fun emptyBodyDigest(): String = Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(ByteArray(0)))

    private companion object {
        const val TEST_NOW = 1_700_000_000L
        const val IDEMPOTENCY_KEY = "01234567-89ab-cdef-0123-456789abcdef"
        const val JTI = "fedcba98-7654-3210-fedc-ba9876543210"
        const val REQUEST_ID = "6f1e2d3c-4b5a-4968-8778-695a4b3c2d1e"
        const val TARGET_AUTH_KEY_ID = "3c8e0000-0000-4000-8000-000000000000"
        const val CODE_SEAL = "jZT-TzOnRkZ4dk1uj_uELeABX5i9Ceu4KOFwfQbZpZ4"
        val CODE_SECRET = ByteArray(32) { 0x03 }
        val SEAL_TAG = "daa-device-code-seal-v1".toByteArray()
        const val KEYS_PATH = "/v1/accounts/auth/keys"
    }
}
