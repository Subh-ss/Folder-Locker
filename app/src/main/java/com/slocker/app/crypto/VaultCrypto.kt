package com.slocker.app.crypto

import android.util.Base64
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.SecureRandom
import java.util.Arrays
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

open class VaultException(message: String, cause: Throwable? = null) : Exception(message, cause)
class InvalidPasswordException(message: String, cause: Throwable? = null) : VaultException(message, cause)
class VaultFormatException(message: String, cause: Throwable? = null) : VaultException(message, cause)

data class VaultHeader(
    val version: Int,
    val kdf: String,
    val salt: ByteArray,
    val opslimit: Int,
    val memlimit: Int,
    val cipher: String,
    val chunkSize: Int,
    val noncePrefix: ByteArray,
    val folderName: String,
    val createdAt: Long,
    val entryType: String = "dir"
) {
    /** Canonical sorted compact JSON matching Python's separators=(",", ":"), sort_keys=True. */
    fun toCanonicalJsonBytes(): ByteArray {
        val sb = StringBuilder(256)
        sb.append('{')
        sb.append("\"chunk_size\":").append(chunkSize)
        sb.append(",\"cipher\":").append(JSONObject.quote(cipher))
        sb.append(",\"created_at\":").append(createdAt)
        if (entryType != "dir") {
            sb.append(",\"entry_type\":").append(JSONObject.quote(entryType))
        }
        sb.append(",\"folder_name\":").append(JSONObject.quote(folderName))
        sb.append(",\"kdf\":").append(JSONObject.quote(kdf))
        sb.append(",\"memlimit\":").append(memlimit)
        sb.append(",\"nonce_prefix\":").append(JSONObject.quote(Base64.encodeToString(noncePrefix, Base64.NO_WRAP)))
        sb.append(",\"opslimit\":").append(opslimit)
        sb.append(",\"salt\":").append(JSONObject.quote(Base64.encodeToString(salt, Base64.NO_WRAP)))
        sb.append(",\"version\":").append(version)
        sb.append('}')
        return sb.toString().toByteArray(StandardCharsets.UTF_8)
    }

    companion object {
        fun fromJsonBytes(raw: ByteArray): VaultHeader {
            val header = try {
                val obj = JSONObject(String(raw, StandardCharsets.UTF_8))
                val entryType = obj.optString("entry_type", "dir")
                if (entryType != "dir" && entryType != "file") {
                    throw VaultFormatException("Invalid entry_type")
                }
                VaultHeader(
                    version = obj.getInt("version"),
                    kdf = obj.getString("kdf"),
                    salt = Base64.decode(obj.getString("salt"), Base64.DEFAULT),
                    opslimit = obj.getInt("opslimit"),
                    memlimit = obj.getInt("memlimit"),
                    cipher = obj.getString("cipher"),
                    chunkSize = obj.getInt("chunk_size"),
                    noncePrefix = Base64.decode(obj.getString("nonce_prefix"), Base64.DEFAULT),
                    folderName = obj.getString("folder_name"),
                    createdAt = obj.getLong("created_at"),
                    entryType = entryType
                )
            } catch (e: VaultFormatException) {
                throw e
            } catch (e: Exception) {
                throw VaultFormatException("Malformed vault header: ${e.message}", e)
            }

            if (header.version != VaultCrypto.FORMAT_VERSION ||
                header.kdf != "argon2id" ||
                header.cipher != "aes-256-gcm"
            ) {
                throw VaultFormatException("Unsupported vault cipher or version")
            }
            if (header.salt.size != VaultCrypto.SALT_SIZE ||
                header.noncePrefix.size != VaultCrypto.NONCE_PREFIX_SIZE
            ) {
                throw VaultFormatException("Invalid salt or nonce prefix size")
            }
            if (header.chunkSize <= 0 || header.chunkSize > 16 * 1024 * 1024) {
                throw VaultFormatException("Invalid vault chunk size")
            }
            return header
        }
    }
}

object VaultCrypto {
    val MAGIC = byteArrayOf('F'.code.toByte(), 'L'.code.toByte(), 'C'.code.toByte(), 'K'.code.toByte(), 'V'.code.toByte(), '1'.code.toByte(), 0)
    const val FORMAT_VERSION = 1
    const val DEFAULT_CHUNK_SIZE = 64 * 1024
    const val SALT_SIZE = 16
    const val NONCE_PREFIX_SIZE = 8
    const val DEFAULT_OPSLIMIT = 2
    const val DEFAULT_MEMLIMIT = 67_108_864 // 64 MiB matching libsodium OPSLIMIT_INTERACTIVE / MEMLIMIT_INTERACTIVE
    private const val GCM_TAG_BITS = 128

    private val rng = SecureRandom()

    fun zeroBuffer(buf: ByteArray?) {
        if (buf != null) Arrays.fill(buf, 0.toByte())
    }

    fun deriveKey(password: CharArray, salt: ByteArray, opslimit: Int, memlimit: Int): ByteArray {
        if (password.isEmpty()) throw InvalidPasswordException("Password cannot be empty")
        val params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withSalt(salt)
            .withIterations(opslimit)
            .withMemoryAsKB(memlimit / 1024)
            .withParallelism(1)
            .build()
        val gen = Argon2BytesGenerator()
        gen.init(params)
        val key = ByteArray(32)
        gen.generateBytes(password, key)
        return key
    }

    fun createHeader(folderName: String, entryType: String = "dir"): VaultHeader {
        val salt = ByteArray(SALT_SIZE).also { rng.nextBytes(it) }
        val prefix = ByteArray(NONCE_PREFIX_SIZE).also { rng.nextBytes(it) }
        return VaultHeader(
            version = FORMAT_VERSION,
            kdf = "argon2id",
            salt = salt,
            opslimit = DEFAULT_OPSLIMIT,
            memlimit = DEFAULT_MEMLIMIT,
            cipher = "aes-256-gcm",
            chunkSize = DEFAULT_CHUNK_SIZE,
            noncePrefix = prefix,
            folderName = folderName,
            createdAt = System.currentTimeMillis() / 1000L,
            entryType = entryType
        )
    }

    fun randomNoncePrefix(): ByteArray = ByteArray(NONCE_PREFIX_SIZE).also { rng.nextBytes(it) }

    private fun chunkNonce(prefix: ByteArray, index: Long): ByteArray {
        if (index >= 0xFFFFFFFFL) throw VaultFormatException("Vault exceeds maximum chunk count")
        return ByteBuffer.allocate(12)
            .put(prefix)
            .putInt(index.toInt())
            .array()
    }

    private fun chunkAad(headerBytes: ByteArray, index: Long, isFinal: Boolean): ByteArray {
        return ByteBuffer.allocate(headerBytes.size + 9)
            .put(headerBytes)
            .putLong(index)
            .put(if (isFinal) 1.toByte() else 0.toByte())
            .array()
    }

    fun readHeader(input: InputStream): Pair<VaultHeader, ByteArray> {
        val dataIn = DataInputStream(input)
        val magic = ByteArray(MAGIC.size)
        try {
            dataIn.readFully(magic)
        } catch (e: Exception) {
            throw VaultFormatException("Not a valid S-Locker vault file", e)
        }
        if (!magic.contentEquals(MAGIC)) {
            throw VaultFormatException("Not a valid S-Locker vault file")
        }
        val version = dataIn.readUnsignedByte()
        val headerLen = dataIn.readInt()
        if (version != FORMAT_VERSION || headerLen <= 0 || headerLen > 1024 * 1024) {
            throw VaultFormatException("Unsupported or corrupt vault header length")
        }
        val headerBytes = ByteArray(headerLen)
        dataIn.readFully(headerBytes)
        return VaultHeader.fromJsonBytes(headerBytes) to headerBytes
    }

    fun encryptStream(src: InputStream, dst: OutputStream, key: ByteArray, header: VaultHeader) {
        val headerBytes = header.toCanonicalJsonBytes()
        val out = DataOutputStream(BufferedOutputStream(dst, 65536))
        out.write(MAGIC)
        out.writeByte(FORMAT_VERSION)
        out.writeInt(headerBytes.size)
        out.write(headerBytes)

        val keySpec = SecretKeySpec(key, "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val bufferedSrc = BufferedInputStream(src, header.chunkSize)

        var current = readUpTo(bufferedSrc, header.chunkSize)
        var index = 0L

        while (true) {
            val next = readUpTo(bufferedSrc, header.chunkSize)
            val isFinal = next.isEmpty()
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(GCM_TAG_BITS, chunkNonce(header.noncePrefix, index)))
            cipher.updateAAD(chunkAad(headerBytes, index, isFinal))
            val ciphertext = cipher.doFinal(current)
            out.writeInt(ciphertext.size)
            out.writeByte(if (isFinal) 1 else 0)
            out.write(ciphertext)
            if (isFinal) break
            current = next
            index++
        }
        out.flush()
    }

    fun decryptStream(src: InputStream, dst: OutputStream, key: ByteArray): VaultHeader {
        val bufferedSrc = BufferedInputStream(src, 65536)
        val (header, headerBytes) = readHeader(bufferedSrc)
        val dataIn = DataInputStream(bufferedSrc)
        val keySpec = SecretKeySpec(key, "AES")
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val out = BufferedOutputStream(dst, 65536)

        var index = 0L
        while (true) {
            val ctLen = try {
                dataIn.readInt()
            } catch (e: Exception) {
                throw VaultFormatException("Truncated chunk frame", e)
            }
            val finalFlag = dataIn.readUnsignedByte()
            if (ctLen < 16 || ctLen > header.chunkSize + 1024) {
                throw VaultFormatException("Invalid encrypted chunk length")
            }
            val ciphertext = ByteArray(ctLen)
            dataIn.readFully(ciphertext)
            val isFinal = finalFlag == 1

            cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(GCM_TAG_BITS, chunkNonce(header.noncePrefix, index)))
            cipher.updateAAD(chunkAad(headerBytes, index, isFinal))
            val plaintext = try {
                cipher.doFinal(ciphertext)
            } catch (e: AEADBadTagException) {
                if (index == 0L) throw InvalidPasswordException("Incorrect password", e)
                throw VaultFormatException("Vault integrity check failed at chunk $index", e)
            }
            if (plaintext.isNotEmpty()) out.write(plaintext)

            if (isFinal) {
                if (bufferedSrc.read() != -1) {
                    throw VaultFormatException("Unexpected trailing bytes after final chunk")
                }
                break
            }
            index++
        }
        out.flush()
        return header
    }

    fun verifyKeyOnVault(src: InputStream, key: ByteArray): VaultHeader {
        val bufferedSrc = BufferedInputStream(src, 65536)
        val (header, headerBytes) = readHeader(bufferedSrc)
        val dataIn = DataInputStream(bufferedSrc)
        val ctLen = dataIn.readInt()
        val isFinal = dataIn.readUnsignedByte() == 1
        val ciphertext = ByteArray(ctLen)
        dataIn.readFully(ciphertext)
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        cipher.init(Cipher.DECRYPT_MODE, SecretKeySpec(key, "AES"), GCMParameterSpec(GCM_TAG_BITS, chunkNonce(header.noncePrefix, 0L)))
        cipher.updateAAD(chunkAad(headerBytes, 0L, isFinal))
        try {
            cipher.doFinal(ciphertext)
        } catch (e: AEADBadTagException) {
            throw InvalidPasswordException("Incorrect password", e)
        }
        return header
    }

    private fun readUpTo(input: InputStream, maxBytes: Int): ByteArray {
        val buf = ByteArray(maxBytes)
        var offset = 0
        while (offset < maxBytes) {
            val n = input.read(buf, offset, maxBytes - offset)
            if (n <= 0) break
            offset += n
        }
        return if (offset == maxBytes) buf else buf.copyOf(offset)
    }
}
