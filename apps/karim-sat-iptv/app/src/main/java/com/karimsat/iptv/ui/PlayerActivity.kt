package com.karimsat.iptv.ui

import android.annotation.SuppressLint
import android.os.Bundle
import android.os.Handler
import android.os.Looper
import android.view.GestureDetector
import android.view.KeyEvent
import android.view.MotionEvent
import android.view.View
import android.view.WindowManager
import android.widget.ImageView
import android.widget.TextView
import androidx.annotation.OptIn
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.WindowCompat
import androidx.core.view.WindowInsetsCompat
import androidx.core.view.WindowInsetsControllerCompat
import androidx.lifecycle.lifecycleScope
import androidx.media3.common.MediaItem
import androidx.media3.common.MediaMetadata
import androidx.media3.common.MimeTypes
import androidx.media3.common.PlaybackException
import androidx.media3.common.Player
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.okhttp.OkHttpDataSource
import androidx.media3.exoplayer.DefaultRenderersFactory
import androidx.media3.exoplayer.ExoPlayer
import androidx.media3.exoplayer.source.DefaultMediaSourceFactory
import androidx.media3.extractor.DefaultExtractorsFactory
import androidx.media3.extractor.ts.DefaultTsPayloadReaderFactory
import androidx.media3.ui.AspectRatioFrameLayout
import androidx.media3.ui.PlayerView
import coil.load
import com.karimsat.iptv.R
import com.karimsat.iptv.data.Kind
import com.karimsat.iptv.data.Net
import com.karimsat.iptv.data.PlayItem
import com.karimsat.iptv.data.Prefs
import com.karimsat.iptv.data.Session
import kotlinx.coroutines.Job
import kotlinx.coroutines.launch
import kotlin.math.abs

@OptIn(UnstableApi::class)
class PlayerActivity : AppCompatActivity() {

    private lateinit var player: ExoPlayer
    private lateinit var playerView: PlayerView
    private lateinit var info: View
    private lateinit var infoTitle: TextView
    private lateinit var infoEpg: TextView
    private lateinit var infoLogo: ImageView
    private lateinit var status: TextView
    private lateinit var btnAspect: TextView
    private val handler = Handler(Looper.getMainLooper())
    private var queue: List<PlayItem> = emptyList()
    private var index = 0
    private var retries = 0
    private var epgJob: Job? = null
    private var resizeMode = 0
    private val resizeModes = intArrayOf(
        AspectRatioFrameLayout.RESIZE_MODE_FIT,
        AspectRatioFrameLayout.RESIZE_MODE_FILL,
        AspectRatioFrameLayout.RESIZE_MODE_ZOOM,
    )
    private val hideInfo = Runnable { info.visibility = View.GONE }

    private val current get() = queue[index]
    private val isLive get() = current.kind == Kind.LIVE

    @SuppressLint("ClickableViewAccessibility")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        queue = Session.queue
        if (queue.isEmpty()) { finish(); return }
        index = (savedInstanceState?.getInt(EXTRA_INDEX) ?: intent.getIntExtra(EXTRA_INDEX, 0)).coerceIn(0, queue.size - 1)
        window.addFlags(WindowManager.LayoutParams.FLAG_KEEP_SCREEN_ON)
        setContentView(R.layout.activity_player)
        hideSystemUi()

        playerView = findViewById(R.id.playerView)
        info = findViewById(R.id.info)
        infoTitle = findViewById(R.id.infoTitle)
        infoEpg = findViewById(R.id.infoEpg)
        infoLogo = findViewById(R.id.infoLogo)
        status = findViewById(R.id.status)
        btnAspect = findViewById(R.id.btnAspect)

        val dataSource = OkHttpDataSource.Factory(Net.playerClient).setUserAgent(Prefs.userAgent)
        val extractors = DefaultExtractorsFactory().setTsExtractorFlags(
            DefaultTsPayloadReaderFactory.FLAG_ALLOW_NON_IDR_KEYFRAMES or DefaultTsPayloadReaderFactory.FLAG_DETECT_ACCESS_UNITS
        )
        val renderers = DefaultRenderersFactory(this)
            .setExtensionRendererMode(DefaultRenderersFactory.EXTENSION_RENDERER_MODE_ON)
            .setEnableDecoderFallback(true)
        player = ExoPlayer.Builder(this, renderers)
            .setMediaSourceFactory(DefaultMediaSourceFactory(dataSource, extractors))
            .build()
        player.addListener(object : Player.Listener {
            override fun onPlayerError(error: PlaybackException) = handleError(error)
            override fun onPlaybackStateChanged(state: Int) {
                when (state) {
                    Player.STATE_READY -> { retries = 0; status.visibility = View.GONE }
                    Player.STATE_ENDED -> if (isLive) play(index) else if (index < queue.size - 1) { Prefs.setPos(current.url, 0); play(index + 1) }
                    else -> {}
                }
            }
        })
        playerView.player = player
        playerView.keepScreenOn = true
        playerView.setControllerVisibilityListener(PlayerView.ControllerVisibilityListener { v ->
            btnAspect.visibility = v
            if (v == View.VISIBLE) showInfo(false) else if (!isLive) info.visibility = View.GONE
        })
        btnAspect.setOnClickListener {
            resizeMode = (resizeMode + 1) % resizeModes.size
            playerView.resizeMode = resizeModes[resizeMode]
        }

        // Swipe up/down to change channel on phones.
        val gestures = GestureDetector(this, object : GestureDetector.SimpleOnGestureListener() {
            override fun onFling(e1: MotionEvent?, e2: MotionEvent, vx: Float, vy: Float): Boolean {
                if (!isLive || e1 == null) return false
                val dy = e2.y - e1.y
                if (abs(dy) > dp(80) && abs(dy) > abs(e2.x - e1.x)) { if (dy < 0) next() else prev(); return true }
                return false
            }
        })
        playerView.setOnTouchListener { _, ev -> gestures.onTouchEvent(ev); false }

        play(index)
    }

    private fun play(i: Int) {
        savePosition()
        index = i
        retries = 0
        handler.removeCallbacksAndMessages(null)
        val item = current
        val mi = MediaItem.Builder()
            .setUri(item.url)
            .setMediaMetadata(MediaMetadata.Builder().setTitle(item.title).build())
        if (item.url.contains(".m3u8", true)) mi.setMimeType(MimeTypes.APPLICATION_M3U8)
        val start = if (item.kind != Kind.LIVE) Prefs.getPos(item.url) else 0L
        if (start > 10_000) {
            player.setMediaItem(mi.build(), start)
            toast(getString(R.string.resumed))
        } else player.setMediaItem(mi.build())
        player.prepare()
        player.playWhenReady = true
        status.visibility = View.GONE
        showInfo(true)
    }

    private fun showInfo(autoHide: Boolean) {
        val item = current
        infoTitle.text = if (isLive) "${index + 1}. ${item.title}" else item.title
        infoLogo.visibility = if (item.logo.isNullOrBlank()) View.GONE else View.VISIBLE
        infoLogo.load(item.logo)
        info.visibility = View.VISIBLE
        handler.removeCallbacks(hideInfo)
        if (autoHide) handler.postDelayed(hideInfo, 5000)
        infoEpg.visibility = View.GONE
        val api = Session.api
        val sid = item.streamId
        if (isLive && api != null && sid != null) {
            epgJob?.cancel()
            epgJob = lifecycleScope.launch {
                try {
                    val now = System.currentTimeMillis() / 1000
                    val list = api.shortEpg(sid).filter { it.end == 0L || it.end > now }
                    if (list.isNotEmpty() && current.streamId == sid) {
                        val lines = mutableListOf(getString(R.string.now, list[0].title))
                        list.getOrNull(1)?.let { lines += getString(R.string.next, it.title) }
                        infoEpg.text = lines.joinToString("\n")
                        infoEpg.visibility = View.VISIBLE
                    }
                } catch (_: Exception) { }
            }
        }
    }

    private fun handleError(e: PlaybackException) {
        if (e.errorCode == PlaybackException.ERROR_CODE_BEHIND_LIVE_WINDOW) {
            player.seekToDefaultPosition(); player.prepare(); return
        }
        if (retries < MAX_RETRIES) {
            retries++
            status.text = getString(R.string.reconnecting)
            status.visibility = View.VISIBLE
            handler.postDelayed({ reconnect() }, 1500L * retries)
        } else {
            status.text = getString(R.string.play_error, e.errorCodeName)
            status.visibility = View.VISIBLE
        }
    }

    private fun reconnect() {
        if (isLive) { player.seekToDefaultPosition() }
        player.prepare()
        player.playWhenReady = true
    }

    private fun next() { if (queue.size > 1) play((index + 1) % queue.size) }
    private fun prev() { if (queue.size > 1) play((index - 1 + queue.size) % queue.size) }

    override fun dispatchKeyEvent(event: KeyEvent): Boolean {
        if (event.action == KeyEvent.ACTION_DOWN) {
            val controllerShown = playerView.isControllerFullyVisible
            when (event.keyCode) {
                KeyEvent.KEYCODE_CHANNEL_UP, KeyEvent.KEYCODE_PAGE_UP -> if (isLive) { next(); return true }
                KeyEvent.KEYCODE_CHANNEL_DOWN, KeyEvent.KEYCODE_PAGE_DOWN -> if (isLive) { prev(); return true }
                KeyEvent.KEYCODE_DPAD_UP -> if (isLive && !controllerShown) { next(); return true }
                KeyEvent.KEYCODE_DPAD_DOWN -> if (isLive && !controllerShown) { prev(); return true }
                KeyEvent.KEYCODE_DPAD_LEFT -> if (!isLive && !controllerShown) { seekBy(-10_000); return true }
                KeyEvent.KEYCODE_DPAD_RIGHT -> if (!isLive && !controllerShown) { seekBy(30_000); return true }
                KeyEvent.KEYCODE_DPAD_CENTER, KeyEvent.KEYCODE_ENTER, KeyEvent.KEYCODE_NUMPAD_ENTER ->
                    if (!controllerShown) { playerView.showController(); return true }
                KeyEvent.KEYCODE_INFO, KeyEvent.KEYCODE_GUIDE -> { showInfo(true); return true }
            }
        }
        return super.dispatchKeyEvent(event)
    }

    private fun seekBy(ms: Long) {
        val d = player.duration
        var p = player.currentPosition + ms
        if (d > 0) p = p.coerceAtMost(d - 1000)
        player.seekTo(p.coerceAtLeast(0))
        playerView.showController()
    }

    private fun savePosition() {
        if (!::player.isInitialized || queue.isEmpty()) return
        val item = queue[index]
        if (item.kind == Kind.LIVE) return
        val d = player.duration
        val p = player.currentPosition
        if (d > 0 && p > 0) Prefs.setPos(item.url, if (p > d - 60_000) 0 else p)
    }

    private fun hideSystemUi() {
        WindowCompat.setDecorFitsSystemWindows(window, false)
        WindowInsetsControllerCompat(window, window.decorView).apply {
            hide(WindowInsetsCompat.Type.systemBars())
            systemBarsBehavior = WindowInsetsControllerCompat.BEHAVIOR_SHOW_TRANSIENT_BARS_BY_SWIPE
        }
    }

    override fun onWindowFocusChanged(hasFocus: Boolean) {
        super.onWindowFocusChanged(hasFocus)
        if (hasFocus) hideSystemUi()
    }

    override fun onSaveInstanceState(outState: Bundle) {
        super.onSaveInstanceState(outState)
        outState.putInt(EXTRA_INDEX, index)
    }

    override fun onStart() {
        super.onStart()
        if (::player.isInitialized && !player.isPlaying && player.playbackState != Player.STATE_IDLE) player.play()
    }

    override fun onStop() {
        super.onStop()
        savePosition()
        if (::player.isInitialized) player.pause()
    }

    override fun onDestroy() {
        handler.removeCallbacksAndMessages(null)
        if (::player.isInitialized) { savePosition(); player.release() }
        super.onDestroy()
    }

    companion object {
        const val EXTRA_INDEX = "index"
        private const val MAX_RETRIES = 4
    }
}
