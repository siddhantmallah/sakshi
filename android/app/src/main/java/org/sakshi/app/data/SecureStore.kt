package org.sakshi.app.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.KeyStore
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Wraps the device state (which contains the Ed25519 identity key and the
 * pseudonym seed) with an AES-256-GCM key that never leaves the Android
 * Keystore. StrongBox is used when the phone has it.
 *
 * Why not keep the Ed25519 key itself in the Keystore: Sakshi derives a new
 * signing key every epoch from a secret seed (SPEC 4.2), which the Keystore
 * cannot do. The seed must be usable by the Rust core, so it is held in app
 * memory while the app runs and stored only in wrapped form.
 *
 * Envelope format (v2): the Keystore key wraps only a random 32-byte data
 * key; the state itself is sealed with that data key in app memory. Sealing
 * the whole state inside StrongBox took about 8 s for a 266 KB state on the
 * SM-S948B and froze the UI (an ANR on 2026-12-12). The data key is unwrapped
 * once per process and kept in memory, like the seed it protects.
 *
 *   v2 file: "SKW2" | iv(12) | wrapped data key (32 + 16 tag) | iv(12) | sealed state
 *   v1 file (still read): iv(12) | state sealed directly with the Keystore key
 */
object SecureStore {
    private const val ALIAS = "sakshi-state-wrap-v1"
    private const val IV_LEN = 12

    private fun keyStore() = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }

    private fun generate(strongBox: Boolean): SecretKey {
        val spec = KeyGenParameterSpec.Builder(
            ALIAS, KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setIsStrongBoxBacked(strongBox)
            .build()
        val g = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        g.init(spec)
        return g.generateKey()
    }

    private fun key(): SecretKey {
        (keyStore().getKey(ALIAS, null) as? SecretKey)?.let { return it }
        return try {
            generate(strongBox = true)
        } catch (e: StrongBoxUnavailableException) {
            generate(strongBox = false)
        }
    }

    private val MAGIC = "SKW2".toByteArray()
    private const val DK_LEN = 32
    private const val WRAPPED_LEN = IV_LEN + DK_LEN + 16

    /** The data key and its wrapped form, created or unwrapped once per process. */
    @Volatile private var dataKey: Pair<ByteArray, ByteArray>? = null

    private fun keystoreSeal(plain: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, key())
        return c.iv + c.doFinal(plain)
    }

    private fun keystoreOpen(blob: ByteArray): ByteArray {
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, key(), GCMParameterSpec(128, blob, 0, IV_LEN))
        return c.doFinal(blob, IV_LEN, blob.size - IV_LEN)
    }

    @Synchronized
    private fun currentDataKey(): Pair<ByteArray, ByteArray> {
        dataKey?.let { return it }
        val dk = ByteArray(DK_LEN).also { SecureRandom().nextBytes(it) }
        return (dk to keystoreSeal(dk)).also { dataKey = it }
    }

    fun encrypt(plain: ByteArray): ByteArray {
        val (dk, wrapped) = currentDataKey()
        val iv = ByteArray(IV_LEN).also { SecureRandom().nextBytes(it) }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.ENCRYPT_MODE, SecretKeySpec(dk, "AES"), GCMParameterSpec(128, iv))
        c.updateAAD(MAGIC)
        return MAGIC + wrapped + iv + c.doFinal(plain)
    }

    fun decrypt(blob: ByteArray): ByteArray {
        if (blob.size < MAGIC.size || !blob.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            return keystoreOpen(blob) // v1
        }
        var o = MAGIC.size
        val wrapped = blob.copyOfRange(o, o + WRAPPED_LEN); o += WRAPPED_LEN
        val dk = keystoreOpen(wrapped)
        synchronized(this) { if (dataKey == null) dataKey = dk to wrapped }
        val c = Cipher.getInstance("AES/GCM/NoPadding")
        c.init(Cipher.DECRYPT_MODE, SecretKeySpec(dk, "AES"), GCMParameterSpec(128, blob, o, IV_LEN))
        c.updateAAD(MAGIC)
        o += IV_LEN
        return c.doFinal(blob, o, blob.size - o)
    }

    /** "StrongBox", "TEE (trusted environment)", "software" or "unknown". */
    fun describe(): String = try {
        val k = key()
        val info = SecretKeyFactory.getInstance(k.algorithm, "AndroidKeyStore")
            .getKeySpec(k, KeyInfo::class.java) as KeyInfo
        when (info.securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX -> "StrongBox"
            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE (trusted environment)"
            KeyProperties.SECURITY_LEVEL_SOFTWARE -> "software"
            else -> "unknown (${info.securityLevel})"
        }
    } catch (e: Exception) {
        "unavailable: ${e.message}"
    }
}
