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

import com.circle.daa.sdk.internal.EpochSeconds
import com.circle.daa.sdk.internal.authkey.Base64Url
import com.circle.daa.sdk.internal.authkey.DuplicateJsonKeys
import com.circle.daa.sdk.internal.securekey.AuthKeyRegistrationRecord
import kotlinx.serialization.SerializationException
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.longOrNull
import java.security.MessageDigest
import java.util.UUID

/*
 * Every constructor, including the synthetic one Kotlin emits for the companion's call to the
 * private one, runs the full approval check in init. No path takes a ready-made code.
 */
public class DaaDeviceAuthorizationSigningInput private constructor(
    exactBytes: ByteArray,
    approval: DeviceApprovalCheck?,
) {
    public constructor(exactBytes: ByteArray) : this(exactBytes, null)

    private val exactBytes: ByteArray = exactBytes.copyOf()

    /** The six-digit code shown in the `approve_device` prompt; null for every other operation. */
    internal val promptMatchingCode: String?

    /**
     * The validated operation discriminator (`transfer`, `withdrawal`, `contract_execution`,
     * `create_account`, `get_device_context`, `register_device_key`, `complete_social_login`,
     * `approve_device`, or `deny_device`),
     * read from the single validation pass below and never re-parsed. Exposed so a
     * protection-profile gate can be applied against the operation class without re-decoding the
     * input.
     */
    internal val operation: String

    /**
     * True for Device Registration Complete (`register_device_key`) and
     * `complete_social_login`, the enrollment operations an AuthKey may sign while
     * still `Created`, before its registration is acknowledged. Read from
     * [operation], never re-parsed.
     */
    internal val permitsPendingRegistration: Boolean

    init {
        val validation =
            DaaDeviceAuthorizationSigningInputValidator.validate(this.exactBytes, EpochSeconds.now())
        val accepted =
            when (validation) {
                is DaaDeviceAuthorizationValidation.Accepted -> validation
                is DaaDeviceAuthorizationValidation.Rejected -> throw DaaSecureKeyException(validation.error)
            }
        operation = accepted.operation
        if ((operation == DaaDeviceAuthorizationSigningInputValidator.APPROVE_DEVICE) != (approval != null)) {
            throw DaaSecureKeyException(DaaSecureKeyError.InvalidSigningInput)
        }
        promptMatchingCode = approval?.verifiedCode(accepted)
        permitsPendingRegistration =
            operation == DaaDeviceAuthorizationSigningInputValidator.COMPLETE_SOCIAL_LOGIN ||
            operation == DaaDeviceAuthorizationSigningInputValidator.REGISTER_DEVICE_KEY
    }

    internal fun signingBytes(): ByteArray = signingBytesAt(EpochSeconds.now())

    internal fun signingBytesAt(nowEpochSeconds: Long): ByteArray =
        exactBytes.copyOf().also {
            DaaDeviceAuthorizationSigningInputValidator.error(it, nowEpochSeconds)?.let { error ->
                throw DaaSecureKeyException(error)
            }
        }

    public companion object {
        /**
         * Creates the input for approving a pending device, deriving the displayed code from the
         * exact request body and its sealed secret. The body hash must match the signed
         * authorization input, the body's `idempotencyKey` must equal the signed
         * `idempotency_key`, and the code secret must match the request's code seal.
         *
         * [requestBody] must be the same immutable byte slice that the caller sends to
         * `POST /v1/accounts/auth/deviceApprovals`. [codeSecret] is the pending request's 32 raw
         * secret bytes, as on iOS: decode the device list's base64url value before passing it.
         * [enteredCode] is the six digits the user typed from the new device's screen; spaces and
         * dashes are ignored, so "482913", "482 913" and "482-913" are the same code. The SDK
         * checks it against the code it derives, which stops an honest host from skipping the
         * comparison; the host's code-entry screen is still trusted, since a host holding
         * [codeSecret] could compute the code itself.
         *
         * The code attests the body's `publicKeyThumbprint`, not its `targetAuthKeyId`. The SDK
         * only checks that the id is a UUID; nothing here ties it to the thumbprint, so the code
         * is not proof of which key gets approved. The server must refuse unless the pending
         * request's key id and thumbprint are the pair the body names.
         *
         * @throws DaaSecureKeyException [DaaSecureKeyError.InvalidSigningInput] when the input,
         *   body and secret do not bind together; [DaaSecureKeyError.MatchingCodeMismatch] when
         *   they do but [enteredCode] is not the code they produce. Both are thrown before any
         *   biometric prompt or Keystore signing call.
         */
        @JvmStatic
        public fun forDeviceApproval(
            exactBytes: ByteArray,
            requestBody: ByteArray,
            codeSecret: ByteArray,
            enteredCode: String,
        ): DaaDeviceAuthorizationSigningInput =
            DaaDeviceAuthorizationSigningInput(
                exactBytes,
                DeviceApprovalCheck(requestBody.copyOf(), codeSecret.copyOf(), enteredCode),
            )
    }
}

/** The approval inputs [DaaDeviceAuthorizationSigningInput] checks against the signed input. */
private class DeviceApprovalCheck(
    private val requestBody: ByteArray,
    private val codeSecret: ByteArray,
    private val enteredCode: String,
) {
    /**
     * Derives the code from [requestBody] and [codeSecret] bound to [accepted], then checks the
     * typed code against it. Throws before any biometric prompt or Keystore call.
     */
    fun verifiedCode(accepted: DaaDeviceAuthorizationValidation.Accepted): String {
        val matchingCode =
            deviceApprovalMatchingCode(
                bodySha256 = accepted.bodySha256,
                idempotencyKey = accepted.idempotencyKey,
                requestBody = requestBody,
                secret = codeSecret,
            )
        // The code is shown as "482 913", so spaces and dashes are ignored, as on iOS.
        val typedDigits = enteredCode.filterNot { it == ' ' || it == '-' }
        if (!MessageDigest.isEqual(
                typedDigits.toByteArray(Charsets.UTF_8),
                matchingCode.toByteArray(Charsets.UTF_8),
            )
        ) {
            throw DaaSecureKeyException(DaaSecureKeyError.MatchingCodeMismatch)
        }
        return matchingCode
    }
}

/** Result of one validation pass: the accepted DAA operation, or the first rejection. */
internal sealed interface DaaDeviceAuthorizationValidation {
    data class Accepted(
        val operation: String,
        val bodySha256: String,
        val idempotencyKey: String?,
    ) : DaaDeviceAuthorizationValidation

    data class Rejected(val error: DaaSecureKeyError) : DaaDeviceAuthorizationValidation
}

internal object DaaDeviceAuthorizationSigningInputValidator {
    private val json = Json { isLenient = false }
    private val headerKeys = setOf("alg", "kid", "typ")
    private val sharedPayloadKeys =
        setOf(
            "aud",
            "body_sha256",
            "canonical_path",
            "discriminator",
            "exp",
            "iat",
            "jti",
            "method",
            "schema_version",
        )
    private const val MAXIMUM_AUTHORIZATION_LIFETIME = 300L
    private const val CLOCK_SKEW_LEEWAY = 60L

    internal fun valid(
        input: ByteArray,
        nowEpochSeconds: Long,
    ): Boolean = error(input, nowEpochSeconds) == null

    internal fun error(
        input: ByteArray,
        nowEpochSeconds: Long,
    ): DaaSecureKeyError? = (validate(input, nowEpochSeconds) as? DaaDeviceAuthorizationValidation.Rejected)?.error

    internal fun validate(
        input: ByteArray,
        nowEpochSeconds: Long,
    ): DaaDeviceAuthorizationValidation {
        val text = input.toString(Charsets.UTF_8)
        if (!text.toByteArray().contentEquals(input)) return malformed()
        val parts = text.split('.')
        if (parts.size != 2) return malformed()
        val header = objectOf(parts[0]) ?: return malformed()
        val payload = objectOf(parts[1]) ?: return malformed()
        if (header.keys != headerKeys || header.string("alg") != "ES256" ||
            header.string("typ") != "aw-device-authorization+jws" || header.string("kid").isNullOrEmpty()
        ) {
            return malformed()
        }
        return payloadValidation(payload, nowEpochSeconds)
    }

    private fun malformed() = DaaDeviceAuthorizationValidation.Rejected(DaaSecureKeyError.InvalidSigningInput)

    private fun objectOf(value: String): JsonObject? =
        try {
            Base64Url.decode(value)?.let { bytes ->
                val text = bytes.toString(Charsets.UTF_8)
                if (!text.toByteArray(Charsets.UTF_8).contentEquals(bytes) ||
                    DuplicateJsonKeys.existAtTopLevel(text)
                ) {
                    null
                } else {
                    json.parseToJsonElement(text).jsonObject
                }
            }
        } catch (_: SerializationException) {
            null
        } catch (_: IllegalArgumentException) {
            null
        }

    private fun payloadValidation(
        value: JsonObject,
        nowEpochSeconds: Long,
    ): DaaDeviceAuthorizationValidation {
        val operation = value.string("discriminator") ?: return malformed()
        val path = value.string("canonical_path") ?: return malformed()
        val iat = value.integer("iat") ?: return malformed()
        val exp = value.integer("exp") ?: return malformed()
        val idempotency = value["idempotency_key"]
        val bodyDigest = value.string("body_sha256") ?: return malformed()
        val operationIsValid =
            when (operation) {
                COMPLETE_SOCIAL_LOGIN ->
                    isPostWithIdempotency(value, path, COMPLETE_SOCIAL_LOGIN_PATH, idempotency)
                GET_DEVICE_CONTEXT ->
                    value.keys == sharedPayloadKeys &&
                        path == GET_DEVICE_CONTEXT_PATH &&
                        value.string("method") == "GET" &&
                        bodyDigest == EMPTY_BODY_SHA256
                CREATE_ACCOUNT -> isPostWithIdempotency(value, path, CREATE_ACCOUNT_PATH, idempotency)
                TRANSFER -> isPostWithIdempotency(value, path, TRANSFER_PATH, idempotency)
                WITHDRAWAL -> isPostWithIdempotency(value, path, WITHDRAWAL_PATH, idempotency)
                CONTRACT_EXECUTION ->
                    isPostWithIdempotency(value, path, CONTRACT_EXECUTION_PATH, idempotency)
                REGISTER_DEVICE_KEY -> isPostWithIdempotency(value, path, REGISTER_DEVICE_KEY_PATH, idempotency)
                APPROVE_DEVICE -> isPostWithIdempotency(value, path, APPROVE_DEVICE_PATH, idempotency)
                DENY_DEVICE -> isPostWithIdempotency(value, path, DENY_DEVICE_PATH, idempotency)
                else -> false
            }
        val claimsAreValid =
            operationIsValid &&
                Base64Url.decode(bodyDigest)?.size == 32 &&
                value.integer("schema_version") == schemaVersionOf(operation) &&
                value.string("aud") == AUDIENCE &&
                runCatching { UUID.fromString(value.string("jti")) }.isSuccess &&
                exp > iat && exp - iat <= MAXIMUM_AUTHORIZATION_LIFETIME &&
                iat > 0
        if (!claimsAreValid || iat > nowEpochSeconds + CLOCK_SKEW_LEEWAY) {
            return malformed()
        }
        return if (exp < nowEpochSeconds - CLOCK_SKEW_LEEWAY) {
            DaaDeviceAuthorizationValidation.Rejected(DaaSecureKeyError.SigningInputExpired)
        } else {
            DaaDeviceAuthorizationValidation.Accepted(
                operation,
                bodyDigest,
                (idempotency as? JsonPrimitive)?.takeIf { it.isString }?.content,
            )
        }
    }

    // Every operation is at schema version 1 except `register_device_key`, which
    // is signed at version 3 on the typed key-registration route.
    private fun schemaVersionOf(operation: String): Long =
        when (operation) {
            REGISTER_DEVICE_KEY -> REGISTER_DEVICE_KEY_SCHEMA_VERSION
            else -> 1L
        }

    private fun isPostWithIdempotency(
        value: JsonObject,
        path: String,
        expectedPath: String,
        idempotency: JsonElement?,
    ): Boolean =
        value.keys == sharedPayloadKeys + "idempotency_key" &&
            path == expectedPath &&
            value.string("method") == "POST" &&
            idempotency is JsonPrimitive &&
            idempotency.isString &&
            runCatching { UUID.fromString(idempotency.content) }.isSuccess

    private fun JsonObject.string(name: String): String? =
        (get(name) as? JsonPrimitive)?.takeIf { it.isString }?.content

    private fun JsonObject.integer(name: String): Long? {
        val value = get(name) as? JsonPrimitive ?: return null
        return if (value.isString || value.booleanOrNull != null) null else value.longOrNull
    }

    internal const val COMPLETE_SOCIAL_LOGIN: String = "complete_social_login"
    internal const val REGISTER_DEVICE_KEY: String = "register_device_key"
    internal const val GET_DEVICE_CONTEXT: String = "get_device_context"
    internal const val CREATE_ACCOUNT: String = "create_account"
    internal const val TRANSFER: String = "transfer"
    internal const val WITHDRAWAL: String = "withdrawal"
    internal const val CONTRACT_EXECUTION: String = "contract_execution"
    internal const val APPROVE_DEVICE: String = "approve_device"
    internal const val DENY_DEVICE: String = "deny_device"

    /**
     * The only operations `AuthKeyProtectionMode.DeviceUnlocked` is permitted to sign — every
     * operation the module's on-device instrumentation tests exercise under it, and nothing
     * else. `DaaSecureKey.signDeviceAuthorization` throws for any operation outside this set under
     * that protection, since `DeviceUnlocked` authorizes signing with no per-signature user
     * verification.
     *
     * Written as an allowlist rather than a denylist of consequential operations (moving money,
     * creating an account) on purpose: an operation this code has never been taught about must
     * fail closed and force a deliberate decision here, not inherit a pass the way a newly added
     * consequential operation would if this only listed what to refuse.
     */
    internal val DEVICE_UNLOCKED_PERMITTED_OPERATIONS: Set<String> =
        setOf(GET_DEVICE_CONTEXT, REGISTER_DEVICE_KEY, COMPLETE_SOCIAL_LOGIN)
    private const val AUDIENCE = "circle-digital-asset-accounts"
    private const val COMPLETE_SOCIAL_LOGIN_PATH = "/v1/accounts/auth/sessions"
    private const val GET_DEVICE_CONTEXT_PATH = "/v1/accounts/auth/context"
    private const val CREATE_ACCOUNT_PATH = "/v1/accounts"
    private const val TRANSFER_PATH = "/v1/accounts/transfers"
    private const val WITHDRAWAL_PATH = "/v1/accounts/withdrawals"
    private const val CONTRACT_EXECUTION_PATH = "/v1/accounts/contractExecutions"
    private const val REGISTER_DEVICE_KEY_PATH = "/v1/accounts/auth/keys"
    private const val REGISTER_DEVICE_KEY_SCHEMA_VERSION = 3L
    private const val APPROVE_DEVICE_PATH = "/v1/accounts/auth/deviceApprovals"
    private const val DENY_DEVICE_PATH = "/v1/accounts/auth/deviceApprovals/deny"
    private val EMPTY_BODY_SHA256: String =
        Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(ByteArray(0)))
}

private val approvalRequestKeys =
    setOf("requestId", "targetAuthKeyId", "publicKeyThumbprint", "codeSeal", "codeNonce", "idempotencyKey")

/**
 * Derives the six-digit approval code only from values bound to the exact request the AuthKey
 * signs. The code seal ties the local secret to the target key; the authorization input's body
 * digest ties those values to the request sent by the caller. Checks the body the way the iOS
 * SDK does: both ids are UUIDs and the body's `idempotencyKey` is the signed `idempotency_key`.
 */
private fun deviceApprovalMatchingCode(
    bodySha256: String,
    idempotencyKey: String?,
    requestBody: ByteArray,
    secret: ByteArray,
): String {
    fun invalid(): Nothing = throw DaaSecureKeyException(DaaSecureKeyError.InvalidSigningInput)

    val requestBodyText = requestBody.toString(Charsets.UTF_8)
    if (!requestBodyText.toByteArray(Charsets.UTF_8).contentEquals(requestBody) ||
        DuplicateJsonKeys.existAtTopLevel(requestBodyText)
    ) {
        invalid()
    }
    val body =
        try {
            Json.parseToJsonElement(requestBodyText).jsonObject
        } catch (_: SerializationException) {
            invalid()
        } catch (_: IllegalArgumentException) {
            invalid()
        }
    if (body.keys != approvalRequestKeys) invalid()
    val requestId = body.string("requestId") ?: invalid()
    val targetAuthKeyId = body.string("targetAuthKeyId") ?: invalid()
    val thumbprint = Base64Url.decode(body.string("publicKeyThumbprint") ?: invalid()) ?: invalid()
    val codeSeal = Base64Url.decode(body.string("codeSeal") ?: invalid()) ?: invalid()
    val codeNonce = Base64Url.decode(body.string("codeNonce") ?: invalid()) ?: invalid()
    val bodyIdempotencyKey = body.string("idempotencyKey") ?: invalid()
    if (!AuthKeyRegistrationRecord.isRegistrationId(requestId) ||
        !AuthKeyRegistrationRecord.isRegistrationId(targetAuthKeyId) ||
        idempotencyKey == null || bodyIdempotencyKey != idempotencyKey ||
        thumbprint.size != 32 || codeSeal.size != 32 || codeNonce.size != 32
    ) {
        invalid()
    }
    if (secret.size != 32) invalid()

    val encodedBodyDigest =
        Base64Url.encode(MessageDigest.getInstance("SHA-256").digest(requestBody))
    if (encodedBodyDigest != bodySha256) invalid()

    val expectedSeal =
        sha256(
            "daa-device-code-seal-v1".toByteArray(Charsets.UTF_8),
            thumbprint,
            secret,
        )
    if (!MessageDigest.isEqual(expectedSeal, codeSeal)) invalid()

    val digest =
        sha256(
            "daa-device-approval-v1".toByteArray(Charsets.UTF_8),
            thumbprint,
            codeNonce,
            secret,
        )
    val codeValue =
        ((digest[0].toLong() and 0xff) shl 24) or
            ((digest[1].toLong() and 0xff) shl 16) or
            ((digest[2].toLong() and 0xff) shl 8) or
            (digest[3].toLong() and 0xff)
    return (codeValue % 1_000_000).toString().padStart(6, '0')
}

private fun sha256(vararg values: ByteArray): ByteArray =
    MessageDigest.getInstance("SHA-256").run {
        values.forEach { update(it) }
        digest()
    }

private fun JsonObject.string(name: String): String? = (get(name) as? JsonPrimitive)?.takeIf { it.isString }?.content
