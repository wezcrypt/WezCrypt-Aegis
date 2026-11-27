package com.karimsat.iptv

import androidx.multidex.MultiDexApplication
import com.karimsat.iptv.data.Prefs

class App : MultiDexApplication() {
    override fun onCreate() {
        super.onCreate()
        Prefs.init(this)
    }
}
