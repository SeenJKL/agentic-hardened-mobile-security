package com.vulnlab.client

import android.app.Application
import com.vulnlab.client.api.NetworkClient

class VulnLabApp : Application() {

    override fun onCreate() {
        super.onCreate()
        NetworkClient.init(this)
    }
}