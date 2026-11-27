package com.karimsat.iptv.ui

import android.content.Intent
import android.os.Bundle
import android.text.Editable
import android.text.TextWatcher
import android.view.LayoutInflater
import android.view.View
import android.widget.EditText
import android.widget.LinearLayout
import android.widget.TextView
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import androidx.lifecycle.lifecycleScope
import com.karimsat.iptv.R
import com.karimsat.iptv.data.Prefs
import com.karimsat.iptv.data.Profile
import com.karimsat.iptv.data.ProfileStore
import com.karimsat.iptv.data.Session
import kotlinx.coroutines.launch

class LoginActivity : AppCompatActivity() {

    private lateinit var inName: EditText
    private lateinit var inServer: EditText
    private lateinit var inUser: EditText
    private lateinit var inPass: EditText
    private lateinit var inM3u: EditText
    private lateinit var btnLogin: TextView
    private lateinit var progress: View
    private var m3uMode = false
    private var busy = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_login)
        inName = findViewById(R.id.inName)
        inServer = findViewById(R.id.inServer)
        inUser = findViewById(R.id.inUser)
        inPass = findViewById(R.id.inPass)
        inM3u = findViewById(R.id.inM3u)
        btnLogin = findViewById(R.id.btnLogin)
        progress = findViewById(R.id.progress)

        findViewById<View>(R.id.tabXtream).setOnClickListener { setMode(false) }
        findViewById<View>(R.id.tabM3u).setOnClickListener { setMode(true) }
        setMode(false)

        // Paste a full get.php / player_api link into the server field -> auto fill.
        inServer.addTextChangedListener(object : TextWatcher {
            override fun beforeTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun onTextChanged(s: CharSequence?, a: Int, b: Int, c: Int) {}
            override fun afterTextChanged(s: Editable?) {
                val parsed = Profile.parseXtreamLink(s?.toString() ?: return) ?: return
                inServer.removeTextChangedListener(this)
                inServer.setText(parsed.first)
                inUser.setText(parsed.second)
                inPass.setText(parsed.third)
                inServer.setSelection(inServer.text.length)
                inServer.addTextChangedListener(this)
            }
        })

        btnLogin.setOnClickListener { submit() }

        val autoOpen = intent.getBooleanExtra(EXTRA_AUTO, true)
        val last = ProfileStore.get(Prefs.lastProfileId)
        if (autoOpen && Prefs.autoLogin && last != null && savedInstanceState == null) {
            openHome(last)
            return
        }
        renderProfiles()
    }

    private fun setMode(m3u: Boolean) {
        m3uMode = m3u
        findViewById<View>(R.id.xtreamBox).visibility = if (m3u) View.GONE else View.VISIBLE
        inM3u.visibility = if (m3u) View.VISIBLE else View.GONE
        findViewById<View>(R.id.tip).visibility = if (m3u) View.GONE else View.VISIBLE
        findViewById<View>(R.id.tabXtream).isSelected = !m3u
        findViewById<View>(R.id.tabM3u).isSelected = m3u
        findViewById<TextView>(R.id.tabXtream).alpha = if (m3u) 0.6f else 1f
        findViewById<TextView>(R.id.tabM3u).alpha = if (m3u) 1f else 0.6f
    }

    private fun renderProfiles() {
        val box = findViewById<LinearLayout>(R.id.profilesBox)
        box.removeAllViews()
        val list = ProfileStore.all()
        findViewById<View>(R.id.profilesTitle).visibility = if (list.isEmpty()) View.GONE else View.VISIBLE
        list.forEach { p ->
            val v = LayoutInflater.from(this).inflate(R.layout.item_profile, box, false)
            v.findViewById<TextView>(R.id.name).text = p.name
            v.findViewById<TextView>(R.id.sub).text = if (p.type == "xtream") "${p.server} · ${p.username}" else p.m3uUrl
            v.findViewById<View>(R.id.open).setOnClickListener { if (!busy) connect(p) }
            v.findViewById<View>(R.id.del).setOnClickListener {
                AlertDialog.Builder(this).setMessage(R.string.delete_q)
                    .setPositiveButton(R.string.delete) { _, _ -> ProfileStore.delete(p.id); renderProfiles() }
                    .setNegativeButton(R.string.cancel, null).show()
            }
            box.addView(v)
        }
        if (list.isNotEmpty()) box.getChildAt(0).findViewById<View>(R.id.open).requestFocus()
    }

    private fun submit() {
        if (busy) return
        val profile: Profile = if (m3uMode) {
            val url = inM3u.text.toString().trim()
            val x = Profile.parseXtreamLink(url)
            when {
                x != null -> Profile(name = nameOr(x.first), type = "xtream", server = x.first, username = x.second, password = x.third)
                url.startsWith("http", true) -> Profile(name = nameOr(url), type = "m3u", m3uUrl = url)
                else -> { toast(getString(R.string.err_url)); return }
            }
        } else {
            val server = Profile.normalizeServer(inServer.text.toString())
            val u = inUser.text.toString().trim()
            val p = inPass.text.toString().trim()
            if (server == null || u.isEmpty() || p.isEmpty()) { toast(getString(R.string.err_fields)); return }
            Profile(name = nameOr(server), type = "xtream", server = server, username = u, password = p)
        }
        connect(profile, isNew = true)
    }

    private fun nameOr(fallback: String): String =
        inName.text.toString().trim().ifEmpty {
            fallback.removePrefix("http://").removePrefix("https://").substringBefore('/').substringBefore(':')
        }

    private fun connect(p: Profile, isNew: Boolean = false) {
        busy = true
        progress.visibility = View.VISIBLE
        btnLogin.text = getString(R.string.logging_in)
        Session.start(p)
        lifecycleScope.launch {
            try {
                Session.login()
                if (isNew) {
                    // replace an existing entry for the same account instead of duplicating it
                    ProfileStore.all().firstOrNull { it.server == p.server && it.username == p.username && it.m3uUrl == p.m3uUrl }
                        ?.let { ProfileStore.delete(it.id) }
                }
                ProfileStore.save(p)
                Prefs.lastProfileId = p.id
                startActivity(Intent(this@LoginActivity, HomeActivity::class.java))
                finish()
            } catch (e: Exception) {
                AlertDialog.Builder(this@LoginActivity)
                    .setTitle(p.name)
                    .setMessage(e.message ?: e.javaClass.simpleName)
                    .setPositiveButton(R.string.ok, null).show()
            } finally {
                busy = false
                progress.visibility = View.GONE
                btnLogin.text = getString(R.string.login)
            }
        }
    }

    private fun openHome(p: Profile) {
        Session.start(p)
        startActivity(Intent(this, HomeActivity::class.java).putExtra(HomeActivity.EXTRA_NEED_LOGIN, true))
        finish()
    }

    companion object { const val EXTRA_AUTO = "auto" }
}
