package com.orlando.lectortarjetas

import android.app.Activity
import android.content.Intent
import android.graphics.Typeface
import android.nfc.NfcAdapter
import android.nfc.Tag
import android.nfc.tech.IsoDep
import android.os.Bundle
import android.provider.Settings
import android.view.View
import android.view.WindowManager
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import java.util.Calendar

// ---------------------------------------------------------------
// Parser TLV minimo
// ---------------------------------------------------------------
object Tlv {

    fun walk(data: ByteArray, start: Int, end: Int, visit: (Int, ByteArray) -> Unit) {
        var i = start
        while (i < end) {
            var b = data[i].toInt() and 0xFF
            if (b == 0x00 || b == 0xFF) {
                i++
                continue
            }
            var tag = b
            val constructed = (b and 0x20) != 0
            i++
            if ((b and 0x1F) == 0x1F) {
                do {
                    if (i >= end) return
                    b = data[i].toInt() and 0xFF
                    tag = (tag shl 8) or b
                    i++
                } while ((b and 0x80) != 0)
            }
            if (i >= end) return
            var len = data[i].toInt() and 0xFF
            i++
            if ((len and 0x80) != 0) {
                val n = len and 0x7F
                if (n == 0 || n > 3 || i + n > end) return
                len = 0
                repeat(n) {
                    len = (len shl 8) or (data[i].toInt() and 0xFF)
                    i++
                }
            }
            if (len < 0 || i + len > end) return
            if (constructed) {
                walk(data, i, i + len, visit)
            } else {
                visit(tag, data.copyOfRange(i, i + len))
            }
            i += len
        }
    }

    fun parse(data: ByteArray): LinkedHashMap<Int, ByteArray> {
        val out = LinkedHashMap<Int, ByteArray>()
        walk(data, 0, data.size) { tag, value ->
            if (!out.containsKey(tag)) out[tag] = value
        }
        return out
    }

    fun findAll(data: ByteArray, wanted: Int): List<ByteArray> {
        val out = mutableListOf<ByteArray>()
        walk(data, 0, data.size) { tag, value ->
            if (tag == wanted) out.add(value)
        }
        return out
    }

    fun parseDol(data: ByteArray): List<Pair<Int, Int>> {
        val out = mutableListOf<Pair<Int, Int>>()
        var i = 0
        while (i < data.size) {
            var b = data[i].toInt() and 0xFF
            var tag = b
            i++
            if ((b and 0x1F) == 0x1F) {
                do {
                    if (i >= data.size) return out
                    b = data[i].toInt() and 0xFF
                    tag = (tag shl 8) or b
                    i++
                } while ((b and 0x80) != 0)
            }
            if (i >= data.size) return out
            val len = data[i].toInt() and 0xFF
            i++
            out.add(tag to len)
        }
        return out
    }
}

fun ByteArray.toHex(): String = joinToString("") { "%02X".format(it) }

// ---------------------------------------------------------------
// Lector EMV sin contacto
// ---------------------------------------------------------------
data class CardData(
    val pan: String,
    val expiry: String?,
    val holder: String?,
    val label: String?,
    val aid: String
)

class EmvException(message: String) : Exception(message)

object EmvReader {

    private class Resp(val data: ByteArray, val sw: Int)

    private val PPSE = "2PAY.SYS.DDF01".toByteArray(Charsets.US_ASCII)

    fun read(iso: IsoDep): CardData {
        iso.connect()
        iso.timeout = 5000
        try {
            val ppse = transmit(iso, apdu(0x00, 0xA4, 0x04, 0x00, PPSE))
            if (ppse.sw != 0x9000) {
                throw EmvException(
                    "La tarjeta no responde al directorio de pago sin contacto (codigo %04X).".format(ppse.sw)
                )
            }
            val aids = Tlv.findAll(ppse.data, 0x4F)
            if (aids.isEmpty()) {
                throw EmvException("No se encontro ninguna aplicacion de pago en la tarjeta.")
            }

            var lastError: String? = null
            for (aid in aids) {
                try {
                    return readApplication(iso, aid)
                } catch (e: EmvException) {
                    lastError = e.message
                }
            }
            throw EmvException(lastError ?: "No se pudo leer la tarjeta.")
        } finally {
            try {
                iso.close()
            } catch (ignored: Exception) {
            }
        }
    }

    private fun readApplication(iso: IsoDep, aid: ByteArray): CardData {
        val sel = transmit(iso, apdu(0x00, 0xA4, 0x04, 0x00, aid))
        if (sel.sw != 0x9000) {
            throw EmvException("No se pudo abrir la aplicacion ${aid.toHex()} (codigo %04X).".format(sel.sw))
        }
        val tags = LinkedHashMap<Int, ByteArray>()
        val selTags = Tlv.parse(sel.data)
        tags.putAll(selTags)

        val pdolData = buildPdolData(selTags[0x9F38])
        val gpoBody = byteArrayOf(0x83.toByte(), pdolData.size.toByte()) + pdolData
        val gpo = transmit(iso, apdu(0x80, 0xA8, 0x00, 0x00, gpoBody))
        if (gpo.sw != 0x9000) {
            throw EmvException("La tarjeta rechazo la lectura (codigo %04X).".format(gpo.sw))
        }
        val gpoTags = Tlv.parse(gpo.data)
        for ((k, v) in gpoTags) tags.putIfAbsent(k, v)

        val afl: ByteArray =
            if (gpo.data.isNotEmpty() && (gpo.data[0].toInt() and 0xFF) == 0x80) {
                val v = gpoTags[0x80]
                if (v != null && v.size > 2) v.copyOfRange(2, v.size) else ByteArray(0)
            } else {
                gpoTags[0x94] ?: ByteArray(0)
            }

        var i = 0
        while (i + 3 < afl.size) {
            val sfi = (afl[i].toInt() and 0xFF) shr 3
            val first = afl[i + 1].toInt() and 0xFF
            val last = minOf(afl[i + 2].toInt() and 0xFF, first + 16)
            for (rec in first..last) {
                val r = transmit(iso, apdu(0x00, 0xB2, rec, (sfi shl 3) or 0x04))
                if (r.sw == 0x9000) {
                    for ((k, v) in Tlv.parse(r.data)) tags.putIfAbsent(k, v)
                }
            }
            i += 4
        }

        var pan = tags[0x5A]?.toHex()?.trimEnd('F')
        var expiry: String? = tags[0x5F24]?.toHex()?.let { s ->
            if (s.length >= 4) s.substring(2, 4) + "/" + s.substring(0, 2) else null
        }

        val track2 = tags[0x57]?.toHex()
        if (track2 != null) {
            val d = track2.indexOf('D')
            if (d > 0) {
                if (pan == null) pan = track2.substring(0, d).trimEnd('F')
                if (expiry == null && track2.length >= d + 5) {
                    expiry = track2.substring(d + 3, d + 5) + "/" + track2.substring(d + 1, d + 3)
                }
            }
        }

        val validPan = pan?.takeIf { p -> p.length in 12..19 && p.all { it.isDigit() } }
            ?: throw EmvException(
                "La tarjeta respondio, pero no entrega el numero por NFC. " +
                    "Es normal en tarjetas que protegen sus datos."
            )

        val holder = tags[0x5F20]?.toString(Charsets.US_ASCII)?.trim()?.takeIf { it.isNotEmpty() }
        val label = tags[0x50]?.toString(Charsets.US_ASCII)?.trim()?.takeIf { it.isNotEmpty() }
        return CardData(validPan, expiry, holder, label, aid.toHex())
    }

    private fun buildPdolData(pdol: ByteArray?): ByteArray {
        if (pdol == null) return ByteArray(0)
        val out = ByteArrayOutputStream()
        for ((tag, len) in Tlv.parseDol(pdol)) {
            val value = ByteArray(len)
            when (tag) {
                0x9F66 -> put(value, byteArrayOf(0x27, 0x00, 0x00, 0x00))
                0x9F1A -> put(value, byteArrayOf(0x08, 0x62))
                0x5F2A -> put(value, byteArrayOf(0x09, 0x28))
                0x9A -> put(value, todayBcd())
                0x9F37 -> SecureRandom().nextBytes(value)
            }
            out.write(value)
        }
        return out.toByteArray()
    }

    private fun put(dest: ByteArray, src: ByteArray) {
        src.copyInto(dest, 0, 0, minOf(src.size, dest.size))
    }

    private fun todayBcd(): ByteArray {
        val c = Calendar.getInstance()
        fun bcd(n: Int) = (((n / 10) shl 4) or (n % 10)).toByte()
        return byteArrayOf(bcd(c.get(Calendar.YEAR) % 100), bcd(c.get(Calendar.MONTH) + 1), bcd(c.get(Calendar.DAY_OF_MONTH)))
    }

    private fun apdu(cla: Int, ins: Int, p1: Int, p2: Int, data: ByteArray? = null): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(cla)
        out.write(ins)
        out.write(p1)
        out.write(p2)
        if (data != null) {
            out.write(data.size)
            out.write(data)
        }
        out.write(0x00)
        return out.toByteArray()
    }

    private fun transmit(iso: IsoDep, cmd: ByteArray): Resp {
        var resp = split(iso.transceive(cmd))
        if ((resp.sw shr 8) == 0x6C) {
            val retry = cmd.copyOf()
            retry[retry.size - 1] = (resp.sw and 0xFF).toByte()
            resp = split(iso.transceive(retry))
        }
        var data = resp.data
        var guard = 0
        while ((resp.sw shr 8) == 0x61 && guard++ < 5) {
            val more = byteArrayOf(0x00, 0xC0.toByte(), 0x00, 0x00, (resp.sw and 0xFF).toByte())
            resp = split(iso.transceive(more))
            data += resp.data
        }
        return Resp(data, resp.sw)
    }

    private fun split(raw: ByteArray): Resp {
        if (raw.size < 2) throw EmvException("Respuesta invalida de la tarjeta.")
        val sw = ((raw[raw.size - 2].toInt() and 0xFF) shl 8) or (raw[raw.size - 1].toInt() and 0xFF)
        return Resp(raw.copyOfRange(0, raw.size - 2), sw)
    }
}

// ---------------------------------------------------------------
// Pantalla
// ---------------------------------------------------------------
class MainActivity : Activity(), NfcAdapter.ReaderCallback {

    private var nfc: NfcAdapter? = null
    private lateinit var status: TextView
    private lateinit var info: TextView
    private lateinit var toggle: Button
    private lateinit var clear: Button
    private lateinit var nfcSettings: Button

    private var card: CardData? = null
    private var revealed = false

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        nfc = NfcAdapter.getDefaultAdapter(this)
        buildUi()
    }

    override fun onResume() {
        super.onResume()
        val adapter = nfc
        nfcSettings.visibility = View.GONE
        when {
            adapter == null -> status.text = "Este telefono no tiene NFC."
            !adapter.isEnabled -> {
                status.text = "El NFC esta apagado. Activalo para leer tarjetas."
                nfcSettings.visibility = View.VISIBLE
            }
            else -> {
                adapter.enableReaderMode(
                    this,
                    this,
                    NfcAdapter.FLAG_READER_NFC_A or
                        NfcAdapter.FLAG_READER_NFC_B or
                        NfcAdapter.FLAG_READER_SKIP_NDEF_CHECK,
                    null
                )
                status.text = "Acerca tu tarjeta a la parte trasera del telefono."
            }
        }
        render()
    }

    override fun onPause() {
        super.onPause()
        nfc?.disableReaderMode(this)
        card = null
        revealed = false
        render()
    }

    override fun onTagDiscovered(tag: Tag) {
        val iso = IsoDep.get(tag)
        if (iso == null) {
            runOnUiThread { showError("Eso no es una tarjeta de pago compatible.") }
            return
        }
        try {
            val data = EmvReader.read(iso)
            runOnUiThread {
                card = data
                revealed = false
                status.text = "Tarjeta leida."
                render()
            }
        } catch (e: EmvException) {
            runOnUiThread { showError(e.message ?: "No se pudo leer la tarjeta.") }
        } catch (e: Exception) {
            runOnUiThread {
                showError("Se perdio el contacto con la tarjeta. Mantenla quieta e intentalo de nuevo.")
            }
        }
    }

    private fun showError(msg: String) {
        card = null
        revealed = false
        status.text = msg
        render()
    }

    private fun render() {
        val c = card
        if (c == null) {
            info.text = ""
            toggle.visibility = View.GONE
            clear.visibility = View.GONE
            return
        }
        val pan = if (revealed) group(c.pan) else group("•".repeat(c.pan.length - 4) + c.pan.takeLast(4))
        val lines = mutableListOf("Numero:  $pan")
        c.expiry?.let { lines.add("Vence:   $it") }
        c.holder?.let { lines.add("Titular: $it") }
        c.label?.let { lines.add("Tarjeta: $it") }
        lines.add("AID:     ${c.aid}")
        info.text = lines.joinToString("\n")
        toggle.text = if (revealed) "Ocultar numero" else "Mostrar numero completo"
        toggle.visibility = View.VISIBLE
        clear.visibility = View.VISIBLE
    }

    private fun group(s: String) = s.chunked(4).joinToString(" ")

    private fun dp(v: Int) = (v * resources.displayMetrics.density).toInt()

    private fun buildUi() {
        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(dp(20), dp(40), dp(20), dp(20))
        }

        root.addView(TextView(this).apply {
            text = "Lector de tarjetas"
            textSize = 26f
            setTypeface(typeface, Typeface.BOLD)
        })

        root.addView(TextView(this).apply {
            text = "Sin internet · Sin almacenamiento · Solo en memoria"
            textSize = 13f
            setPadding(0, dp(4), 0, dp(24))
        })

        status = TextView(this).apply { textSize = 16f }
        root.addView(status)

        info = TextView(this).apply {
            textSize = 17f
            typeface = Typeface.MONOSPACE
            setPadding(0, dp(24), 0, dp(24))
        }
        root.addView(info)

        toggle = Button(this).apply {
            visibility = View.GONE
            setOnClickListener {
                revealed = !revealed
                render()
            }
        }
        root.addView(toggle)

        clear = Button(this).apply {
            text = "Borrar de la pantalla"
            visibility = View.GONE
            setOnClickListener {
                card = null
                revealed = false
                status.text = "Datos borrados. Acerca una tarjeta para leer de nuevo."
                render()
            }
        }
        root.addView(clear)

        nfcSettings = Button(this).apply {
            text = "Abrir ajustes de NFC"
            visibility = View.GONE
            setOnClickListener { startActivity(Intent(Settings.ACTION_NFC_SETTINGS)) }
        }
        root.addView(nfcSettings)

        setContentView(root)
    }
}
