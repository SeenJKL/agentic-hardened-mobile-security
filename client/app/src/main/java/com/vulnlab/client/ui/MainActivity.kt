package com.vulnlab.client.ui

import android.os.Bundle
import android.widget.*
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.vulnlab.client.R
import com.vulnlab.client.api.NetworkClient
import com.vulnlab.client.model.*
import com.vulnlab.client.api.VulnLabApi
import kotlinx.coroutines.launch

class MainActivity : AppCompatActivity() {

    private var session: Session? = null
    private lateinit var api: VulnLabApi

    // UI refs
    private lateinit var statusText: TextView
    private lateinit var etUsername: EditText
    private lateinit var etPassword: EditText
    private lateinit var etTargetId: EditText
    private lateinit var etSearchQuery: EditText
    private lateinit var etExportFormat: EditText
    private lateinit var etNotes: EditText
    private lateinit var btnLogin: Button
    private lateinit var btnRegister: Button
    private lateinit var btnGetProfile: Button
    private lateinit var btnUpdateProfile: Button
    private lateinit var btnSearch: Button
    private lateinit var btnExport: Button
    private lateinit var btnAdminList: Button
    private lateinit var btnDeleteUser: Button
    private lateinit var outputText: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (!::api.isInitialized) {
            api = NetworkClient.api
        }
        setContentView(R.layout.activity_main)
        bindViews()
        setupListeners()
    }

    private fun bindViews() {
        statusText    = findViewById(R.id.statusText)
        etUsername    = findViewById(R.id.etUsername)
        etPassword    = findViewById(R.id.etPassword)
        etTargetId    = findViewById(R.id.etTargetId)
        etSearchQuery = findViewById(R.id.etSearchQuery)
        etExportFormat = findViewById(R.id.etExportFormat)
        etNotes       = findViewById(R.id.etNotes)
        btnLogin      = findViewById(R.id.btnLogin)
        btnRegister   = findViewById(R.id.btnRegister)
        btnGetProfile = findViewById(R.id.btnGetProfile)
        btnUpdateProfile = findViewById(R.id.btnUpdateProfile)
        btnSearch     = findViewById(R.id.btnSearch)
        btnExport     = findViewById(R.id.btnExport)
        btnAdminList  = findViewById(R.id.btnAdminList)
        btnDeleteUser = findViewById(R.id.btnDeleteUser)
        outputText    = findViewById(R.id.outputText)
    }

    private fun setupListeners() {

        btnLogin.setOnClickListener {
            lifecycleScope.launch {
                try {
                    val resp = api.login(
                        LoginRequest(etUsername.text.toString(), etPassword.text.toString())
                    )
                    if (resp.isSuccessful) {
                        val body = resp.body()!!
                        session = Session(body.userId, body.username, body.token, body.role)
                        statusText.text = "Logged in as ${body.username} (${body.role})"
                        // V5 observation: password arrives from server in plaintext
                        show("Login OK\ntoken: ${body.token}\npassword_from_server: ${body.password}")
                    } else {
                        show("Login failed: ${resp.errorBody()?.string()}")
                    }
                } catch (e: Exception) { show("Error: ${e.message}") }
            }
        }

        btnRegister.setOnClickListener {
            lifecycleScope.launch {
                try {
                    val resp = api.register(
                        RegisterRequest(etUsername.text.toString(), etPassword.text.toString())
                    )
                    if (resp.isSuccessful) show("Registered: ${resp.body()}")
                    else show("Register failed: ${resp.errorBody()?.string()}")
                } catch (e: Exception) { show("Error: ${e.message}") }
            }
        }

        btnGetProfile.setOnClickListener {
            val s = session ?: return@setOnClickListener noSession()
            val targetId = etTargetId.text.toString().toIntOrNull() ?: s.userId
            // V3: client lets you fetch any userId — IDOR exercised here
            lifecycleScope.launch {
                try {
                    val resp = api.getProfile(targetId, s.bearerToken)
                    if (resp.isSuccessful) show("Profile:\n${resp.body()}")
                    else show("Error: ${resp.errorBody()?.string()}")
                } catch (e: Exception) { show("Error: ${e.message}") }
            }
        }

        btnUpdateProfile.setOnClickListener {
            val s = session ?: return@setOnClickListener noSession()
            val targetId = etTargetId.text.toString().toIntOrNull() ?: s.userId
            // V3: IDOR — updates any user's profile
            lifecycleScope.launch {
                try {
                    val resp = api.updateProfile(
                        targetId,
                        UpdateProfileRequest(notes = etNotes.text.toString()),
                        s.bearerToken
                    )
                    show("Update: ${resp.body()}")
                } catch (e: Exception) { show("Error: ${e.message}") }
            }
        }

        btnSearch.setOnClickListener {
            val s = session ?: return@setOnClickListener noSession()
            // V1: query passed raw to server → SQLi
            lifecycleScope.launch {
                try {
                    val resp = api.searchUsers(etSearchQuery.text.toString(), s.bearerToken)
                    if (resp.isSuccessful) show("Search results:\n${resp.body()?.results}")
                    else show("Error: ${resp.errorBody()?.string()}")
                } catch (e: Exception) { show("Error: ${e.message}") }
            }
        }

        btnExport.setOnClickListener {
            val s = session ?: return@setOnClickListener noSession()
            val targetId = etTargetId.text.toString().toIntOrNull() ?: s.userId
            val fmt = etExportFormat.text.toString().ifBlank { "json" }
            // V4: format field → command injection on server
            lifecycleScope.launch {
                try {
                    val resp = api.exportProfile(targetId, ExportRequest(format = fmt), s.bearerToken)
                    if (resp.isSuccessful) show("Export:\nstdout=${resp.body()?.stdout}\nstderr=${resp.body()?.stderr}\ncmd=${resp.body()?.cmd}")
                    else show("Error: ${resp.errorBody()?.string()}")
                } catch (e: Exception) { show("Error: ${e.message}") }
            }
        }

        btnAdminList.setOnClickListener {
            val s = session ?: return@setOnClickListener noSession()
            // V2: forge role=admin in JWT to bypass this check
            lifecycleScope.launch {
                try {
                    val resp = api.adminListUsers(s.bearerToken)
                    if (resp.isSuccessful) show("All users:\n${resp.body()?.users}")
                    else show("Forbidden: ${resp.errorBody()?.string()}")
                } catch (e: Exception) { show("Error: ${e.message}") }
            }
        }

        btnDeleteUser.setOnClickListener {
            val s = session ?: return@setOnClickListener noSession()
            val targetId = etTargetId.text.toString().toIntOrNull() ?: return@setOnClickListener
            // V3: IDOR delete — no ownership check on server
            lifecycleScope.launch {
                try {
                    val resp = api.deleteUser(targetId, s.bearerToken)
                    show("Delete: ${resp.body()}")
                } catch (e: Exception) { show("Error: ${e.message}") }
            }
        }
    }

    private fun show(msg: String) {
        outputText.text = msg
    }

    private fun noSession() {
        statusText.text = "Not logged in"
    }
}





























