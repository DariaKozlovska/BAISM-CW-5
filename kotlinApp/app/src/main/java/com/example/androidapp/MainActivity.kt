package com.example.androidapp

import android.os.Bundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.Base64
import android.widget.Button
import android.widget.EditText
import android.widget.TextView
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.security.spec.MGF1ParameterSpec
import javax.crypto.spec.OAEPParameterSpec
import javax.crypto.spec.PSource

class MainActivity : AppCompatActivity() {

    // Emulator: 10.0.2.2 to adres Twojego Maca
    private val baseUrl = "http://10.0.2.2:8000"
    private val keyAlias = "rsa_key_alias"

    // Wspólny klucz AES trzymany w pamięci aplikacji
    private var aesKey: SecretKeySpec? = null

    private lateinit var tvStatus: TextView
    private lateinit var etCipher: EditText
    private lateinit var etPlain: EditText

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        tvStatus = findViewById(R.id.tvStatus)
        etCipher = findViewById(R.id.etCipher)
        etPlain = findViewById(R.id.etPlain)

        findViewById<Button>(R.id.btnRegister).setOnClickListener { runAsync { registerKey() } }
        findViewById<Button>(R.id.btnSecret).setOnClickListener { runAsync { fetchSecret() } }
        findViewById<Button>(R.id.btnMessage).setOnClickListener { runAsync { fetchMessage() } }
    }

    // ---------- Przycisk 1 ----------
    private fun registerKey() {
        android.util.Log.d("androidApp", "klik: registerKey")
        setStatus("Generuję/pobieram parę RSA w Keystore...")
        val publicKey = getOrCreateKeyPair().public
        val b64 = Base64.encodeToString(publicKey.encoded, Base64.NO_WRAP)

        val body = JSONObject().put("public_key", b64).toString()
        val (code, resp) = httpRequest("$baseUrl/register-key", "POST", body)

        if (code == 200) {
            val status = JSONObject(resp).getString("status")
            setStatus("Klucz wysłany, status: $status")
        } else {
            setStatus("Błąd $code: $resp")
        }
    }

    // ---------- Przycisk 2 ----------
    private fun fetchSecret() {
        setStatus("Pobieram zaszyfrowany sekret...")
        val (code, resp) = httpRequest("$baseUrl/get-secret", "GET")
        if (code != 200) {
            setStatus("Błąd $code: $resp")
            return
        }

        val encrypted = Base64.decode(JSONObject(resp).getString("encrypted_secret"), Base64.DEFAULT)

        // Odszyfrowanie kluczem prywatnym z Keystore (klucz prywatny nigdy nie opuszcza telefonu)
        val cipher = Cipher.getInstance("RSA/ECB/OAEPPadding")

        val oaepParams = OAEPParameterSpec(
            "SHA-256",
            "MGF1",
            MGF1ParameterSpec.SHA1,
            PSource.PSpecified.DEFAULT
        )

        cipher.init(
            Cipher.DECRYPT_MODE,
            getOrCreateKeyPair().private,
            oaepParams
        )

        val keyBytes = cipher.doFinal(encrypted)

        aesKey = SecretKeySpec(keyBytes, "AES")
        setStatus("Odebrano klucz AES, długość: ${keyBytes.size} bajtów (${keyBytes.size * 8} bitów)")
    }

    // ---------- Przycisk 3 ----------
    private fun fetchMessage() {
        val key = aesKey
        if (key == null) {
            setStatus("Najpierw krok 2: Odbierz wspólny sekret AES")
            return
        }

        setStatus("Pobieram zaszyfrowaną wiadomość...")
        val (code, resp) = httpRequest("$baseUrl/get-message", "GET")
        if (code != 200) {
            setStatus("Błąd $code: $resp")
            return
        }

        val cipherB64 = JSONObject(resp).getString("ciphertext")
        runOnUiThread { etCipher.setText(cipherB64) }

        val raw = Base64.decode(cipherB64, Base64.DEFAULT)
        val iv = raw.copyOfRange(0, 12)           // pierwsze 12 bajtów to IV
        val ciphertextAndTag = raw.copyOfRange(12, raw.size)  // reszta: ciphertext || tag

        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))  // tag 128 bitów
        val plain = String(cipher.doFinal(ciphertextAndTag), Charsets.UTF_8)

        runOnUiThread { etPlain.setText(plain) }
        setStatus("Odszyfrowano wiadomość (AES-GCM, tag poprawny)")
    }

    // ---------- Keystore ----------
    private fun getOrCreateKeyPair(): KeyPair {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

        if (!ks.containsAlias(keyAlias)) {
            val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore")
            kpg.initialize(
                KeyGenParameterSpec.Builder(
                    keyAlias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setKeySize(2048)
                    .setDigests(KeyProperties.DIGEST_SHA256)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_RSA_OAEP)
                    .build()
            )
            kpg.generateKeyPair()
        }

        val privateKey = ks.getKey(keyAlias, null) as PrivateKey
        val publicKey = ks.getCertificate(keyAlias).publicKey
        return KeyPair(publicKey, privateKey)
    }

    // ---------- Pomocnicze ----------
    private fun httpRequest(url: String, method: String, body: String? = null): Pair<Int, String> {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = method
            connectTimeout = 5000
            readTimeout = 5000
            if (body != null) {
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
                outputStream.use { it.write(body.toByteArray(Charsets.UTF_8)) }
            }
        }
        val code = conn.responseCode
        val stream = if (code in 200..299) conn.inputStream else conn.errorStream
        val text = stream?.bufferedReader()?.use { it.readText() } ?: ""
        conn.disconnect()
        return code to text
    }

    // Sieć i kryptografia nie mogą być na wątku UI
    private fun runAsync(block: () -> Unit) {
        Thread {
            try {
                block()
            } catch (e: Exception) {
                setStatus("Błąd: ${e.javaClass.simpleName}: ${e.message}")
            }
        }.start()
    }

    private fun setStatus(msg: String) {
        runOnUiThread { tvStatus.text = "Status: $msg" }
    }
}