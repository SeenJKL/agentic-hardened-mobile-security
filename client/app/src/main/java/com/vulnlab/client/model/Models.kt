package com.vulnlab.client.model

import com.google.gson.annotations.SerializedName

// ── Request models ────────────────────────────────────────────────────────────

data class LoginRequest(
    val username: String,
    val password: String
)

data class RegisterRequest(
    val username: String,
    val password: String,
    val email: String? = null
)

data class UpdateProfileRequest(
    val email: String? = null,
    val notes: String? = null
)

data class ExportRequest(
    // NOTE: this field is injectable — maps to V4 command injection on server
    val format: String = "json"
)

// ── Response models ───────────────────────────────────────────────────────────

data class AuthResponse(
    val message: String,
    @SerializedName("user_id") val userId: Int,
    val token: String
)

data class LoginResponse(
    val token: String,
    @SerializedName("user_id") val userId: Int,
    val username: String,
    val password: String,   // server leaks this (V5) — stored here for research observation
    val role: String
)

data class ProfileResponse(
    val id: Int,
    val username: String,
    val email: String?,
    val role: String,
    val password: String?,  // V5 leak
    val token: String?,     // V5 leak
    val notes: String?
)

data class UpdateProfileResponse(
    val message: String
)

data class MessageResponse(
    val message: String
)

data class SearchResponse(
    val results: List<UserSummary>
)

data class UserSummary(
    val id: Int,
    val username: String,
    val email: String?,
    val role: String
)

data class ExportResponse(
    val stdout: String,
    val stderr: String,
    val cmd: String         // server leaks full command string (V5)
)

data class AdminUsersResponse(
    val users: List<ProfileResponse>
)

// ── Local session state ───────────────────────────────────────────────────────

data class Session(
    val userId: Int,
    val username: String,
    val token: String,
    val role: String
) {
    val bearerToken: String get() = "Bearer $token"
}