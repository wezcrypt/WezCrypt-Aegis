package com.karimsat.iptv.ui

import android.app.Activity
import android.content.Context
import android.view.View
import android.widget.TextView
import android.widget.Toast

fun Context.toast(msg: String) = Toast.makeText(this, msg, Toast.LENGTH_SHORT).show()

fun View.focusZoom(scale: Float = 1.06f) {
    setOnFocusChangeListener { v, has ->
        v.animate().scaleX(if (has) scale else 1f).scaleY(if (has) scale else 1f).setDuration(120).start()
    }
}

fun Context.dp(v: Int): Int = (v * resources.displayMetrics.density).toInt()

/** Small helper around the shared loading / error / empty view (part_state.xml). */
class StateView(a: Activity, private val onRetry: () -> Unit) {
    private val root: View = a.findViewById(com.karimsat.iptv.R.id.state)
    private val progress: View = a.findViewById(com.karimsat.iptv.R.id.stateProgress)
    private val text: TextView = a.findViewById(com.karimsat.iptv.R.id.stateText)
    private val retry: View = a.findViewById(com.karimsat.iptv.R.id.stateRetry)

    init { retry.setOnClickListener { onRetry() } }

    fun loading(msg: String) { root.visibility = View.VISIBLE; progress.visibility = View.VISIBLE; text.text = msg; retry.visibility = View.GONE }
    fun error(msg: String) { root.visibility = View.VISIBLE; progress.visibility = View.GONE; text.text = msg; retry.visibility = View.VISIBLE; retry.requestFocus() }
    fun empty(msg: String) { root.visibility = View.VISIBLE; progress.visibility = View.GONE; text.text = msg; retry.visibility = View.GONE }
    fun hide() { root.visibility = View.GONE }
}
