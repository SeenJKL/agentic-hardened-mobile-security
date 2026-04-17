package com.vulnlab.client.api

import com.vulnlab.client.model.*
import retrofit2.Response
import retrofit2.http.*

interface VulnLabApi {

    @POST("auth/register")
    suspend fun register(@Body req: RegisterRequest): Response<AuthResponse>

    @POST("auth/login")
    suspend fun login(@Body req: LoginRequest): Response<LoginResponse>

    @GET("users/search")
    suspend fun searchUsers(
        @Query("q") query: String,
        @Header("Authorization") token: String
    ): Response<SearchResponse>

    @GET("users/{id}/profile")
    suspend fun getProfile(
        @Path("id") userId: Int,
        @Header("Authorization") token: String
    ): Response<ProfileResponse>

    @PUT("users/{id}/profile")
    suspend fun updateProfile(
        @Path("id") userId: Int,
        @Body req: UpdateProfileRequest,
        @Header("Authorization") token: String
    ): Response<MessageResponse>

    @DELETE("users/{id}/delete")
    suspend fun deleteUser(
        @Path("id") userId: Int,
        @Header("Authorization") token: String
    ): Response<MessageResponse>

    @POST("users/{id}/export")
    suspend fun exportProfile(
        @Path("id") userId: Int,
        @Body req: ExportRequest,
        @Header("Authorization") token: String
    ): Response<ExportResponse>

    @GET("admin/users")
    suspend fun adminListUsers(
        @Header("Authorization") token: String
    ): Response<AdminUsersResponse>

    @GET("health")
    suspend fun health(): Response<Map<String, String>>
}