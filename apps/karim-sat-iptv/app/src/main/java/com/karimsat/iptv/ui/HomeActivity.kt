package com.karimsat.iptv.ui

import android.content.Intent
import android.os.Bundle
import android.view.View
import android.widget.CheckBox
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.RadioButton
import android.widget.RadioGroup
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.karimsat.iptv.R
import com.karimsat.iptv.data.Kind
import com.karimsat.iptv.data.Prefs
import com.karimsat.iptv.data.ProfileStore
import com.karimsat.iptv.data.Session
import kotlinx.coroutines.launch
import java.text.DateFormat
import java.util.Date

class HomeActivity : AppCompatActivity() {

    private lateinit var account: TextView

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        if (Session.profile == null) {
            val p = ProfileStore.get(Prefs.lastProfileId)
            if (p == null) { backToLogin(); return }
            Session.start(p)
        }
        setContentView(R.layout.activity_home)
        account = findViewById(R.id.account)
        findViewById<TextView>(R.id.title).text = Session.profile!!.name

        val tiles = findViewById<LinearLayout>(R.id.tiles)
        if (resources.getBoolean(R.bool.is_land)) {
            tiles.orientation = LinearLayout.HORIZONTAL
            for (i in 0 until tiles.childCount) {
                val c = tiles.getChildAt(i)
                c.layoutParams = (c.layoutParams as LinearLayout.LayoutParams).apply { width = 0; weight = 1f }
            }
        }
        bindTile(R.id.tileLive, Kind.LIVE)
        bindTile(R.id.tileMovies, Kind.MOVIE)
        bindTile(R.id.tileSeries, Kind.SERIES)
        findViewById<View>(R.id.tileSeries).visibility = if (Session.api == null) View.GONE else View.VISIBLE

        findViewById<View>(R.id.btnPlaylists).setOnClickListener { backToLogin() }
        findViewById<View>(R.id.btnRefresh).setOnClickListener { Session.clearCache(); login() }
        findViewById<View>(R.id.btnSettings).setOnClickListener { showSettings() }
        findViewById<View>(R.id.tileLive).requestFocus()

        if (Session.account == null) login() else renderAccount()
    }

    private fun bindTile(id: Int, kind: Kind) {
        val v = findViewById<View>(id)
        v.focusZoom(1.05f)
        v.setOnClickListener {
            startActivity(Intent(this, BrowseActivity::class.java).putExtra(BrowseActivity.EXTRA_KIND, kind.name))
        }
    }

    private fun login() {
        account.text = getString(R.string.logging_in)
        lifecycleScope.launch {
            try {
                Session.login()
                renderAccount()
            } catch (e: Exception) {
                account.text = e.message ?: "Error"
                AlertDialog.Builder(this@HomeActivity)
                    .setTitle(Session.profile?.name)
                    .setMessage(e.message ?: e.javaClass.simpleName)
                    .setPositiveButton(R.string.retry) { _, _ -> login() }
                    .setNegativeButton(R.string.playlists) { _, _ -> backToLogin() }
                    .show()
            }
        }
    }

    private fun renderAccount() {
        val ui = Session.account?.optJSONObject("user_info")
        if (ui == null) { account.text = Session.profile?.m3uUrl ?: ""; return }
        val exp = ui.optString("exp_date").toLongOrNull()
        val expText = if (exp == null || exp == 0L) getString(R.string.unlimited)
        else DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(exp * 1000))
        account.text = listOf(
            getString(R.string.expires, expText),
            getString(R.string.connections, ui.optString("active_cons", "0"), ui.optString("max_connections", "-")),
            getString(R.string.status, ui.optString("status", "")),
        ).joinToString("   ·   ")
    }

    private fun showSettings() {
        val pad = dp(20)
        val box = LinearLayout(this).apply { orientation = LinearLayout.VERTICAL; setPadding(pad, pad, pad, 0) }
        box.addView(TextView(this).apply { text = getString(R.string.live_format) })
        val group = RadioGroup(this).apply { orientation = RadioGroup.HORIZONTAL }
        val rbTs = RadioButton(this).apply { text = "MPEG-TS (.ts)"; id = View.generateViewId() }
        val rbHls = RadioButton(this).apply { text = "HLS (.m3u8)"; id = View.generateViewId() }
        group.addView(rbTs); group.addView(rbHls)
        group.check(if (Prefs.liveFormat == "m3u8") rbHls.id else rbTs.id)
        box.addView(group)
        box.addView(TextView(this).apply { text = getString(R.string.user_agent); setPadding(0, pad / 2, 0, 0) })
        val ua = EditText(this).apply { setText(Prefs.userAgent); isSingleLine = true }
        box.addView(ua)
        val auto = CheckBox(this).apply { text = getString(R.string.auto_login); isChecked = Prefs.autoLogin }
        box.addView(auto)
        AlertDialog.Builder(this).setTitle(R.string.settings).setView(box)
            .setPositiveButton(R.string.ok) { _, _ ->
                Prefs.liveFormat = if (group.checkedRadioButtonId == rbHls.id) "m3u8" else "ts"
                Prefs.userAgent = ua.text.toString().trim()
                Prefs.autoLogin = auto.isChecked
            }
            .setNegativeButton(R.string.cancel, null).show()
    }

    private fun backToLogin() {
        startActivity(Intent(this, LoginActivity::class.java).putExtra(LoginActivity.EXTRA_AUTO, false))
        finish()
    }

    companion object { const val EXTRA_NEED_LOGIN = "need_login" }
}
