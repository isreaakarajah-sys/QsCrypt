package com.qscrypt.app

import android.content.Context
import android.database.Cursor
import android.database.MatrixCursor
import android.os.CancellationSignal
import android.os.Handler
import android.os.HandlerThread
import android.os.ParcelFileDescriptor
import android.os.ProxyFileDescriptorCallback
import android.os.storage.StorageManager
import android.provider.DocumentsContract
import android.provider.DocumentsContract.Document
import android.provider.DocumentsContract.Root
import android.provider.DocumentsProvider
import android.system.ErrnoException
import android.system.OsConstants
import android.webkit.MimeTypeMap
import java.io.FileNotFoundException

/**
 * Open vaults as storage locations: they appear in the Files app and in the
 * file picker of every app while they are open (and the app unlocked), and
 * disappear when they are closed or the app locks. Files are read and
 * written through the engine (decrypted in memory only, never to a disk).
 * Vaults set to "view only" never appear here.
 *
 * Document ids are "<vault handle>|<path inside the vault>".
 */
class VaultDocuments : DocumentsProvider() {
    companion object {
        /** "<application id>.vaults", as declared in the manifest. */
        fun authority(context: Context) = context.packageName + ".vaults"
        private const val MAX_WRITE = 256L shl 20

        private val ROOT_COLUMNS = arrayOf(Root.COLUMN_ROOT_ID, Root.COLUMN_DOCUMENT_ID, Root.COLUMN_TITLE, Root.COLUMN_SUMMARY, Root.COLUMN_FLAGS, Root.COLUMN_ICON, Root.COLUMN_AVAILABLE_BYTES)
        private val DOC_COLUMNS = arrayOf(Document.COLUMN_DOCUMENT_ID, Document.COLUMN_DISPLAY_NAME, Document.COLUMN_MIME_TYPE, Document.COLUMN_SIZE, Document.COLUMN_LAST_MODIFIED, Document.COLUMN_FLAGS)

        /** A vault file as other apps open it (MobiOffice, a PDF reader...): read
         *  through this provider, and written back when the vault is not
         *  read-only. Nothing is decrypted to the phone's storage. */
        fun uriOf(context: Context, handle: Long, path: String): android.net.Uri =
            DocumentsContract.buildDocumentUri(authority(context), "$handle|$path")

        /** The vault as a drive in the phone's Files app. */
        fun rootUri(context: Context, handle: Long): android.net.Uri =
            DocumentsContract.buildRootUri(authority(context), handle.toString())

        /** The vaults or the lock changed: the Files app asks again. */
        fun changed(context: Context) {
            runCatching { context.contentResolver.notifyChange(DocumentsContract.buildRootsUri(authority(context)), null) }
        }

        private var thread: HandlerThread? = null
        private fun handler(): Handler {
            val t = thread ?: HandlerThread("qscrypt-documents").also { it.start(); thread = it }
            return Handler(t.looper)
        }
    }

    override fun onCreate(): Boolean = true

    private val auth: String get() = authority(context ?: throw FileNotFoundException("no context"))

    /** The vaults offered now: open, not view-only, with the app unlocked. Being
     *  used by another app counts as use: unused vaults close after a while. */
    private fun vaults(): List<Session> {
        if (AppState.locked) return emptyList()
        AppState.touched()
        return AppState.sessions.filter { it.info.extra.optJSONObject("policy")?.optBoolean("viewOnly") != true }
    }

    private fun split(id: String): Pair<Session, String> {
        val i = id.indexOf('|')
        if (i <= 0) throw FileNotFoundException(id)
        val h = id.substring(0, i).toLongOrNull() ?: throw FileNotFoundException(id)
        val s = vaults().firstOrNull { it.handle == h } ?: throw FileNotFoundException("the vault is closed")
        return s to id.substring(i + 1).ifEmpty { "/" }
    }

    private fun parentOf(path: String): String = path.substringBeforeLast('/', "").ifEmpty { "/" }
    private fun nameOf(path: String): String = path.substringAfterLast('/')
    private fun child(dir: String, name: String) = if (dir == "/") "/$name" else "$dir/$name"

    private fun mime(name: String, dir: Boolean): String {
        if (dir) return Document.MIME_TYPE_DIR
        val ext = name.substringAfterLast('.', "").lowercase()
        return MimeTypeMap.getSingleton().getMimeTypeFromExtension(ext) ?: "application/octet-stream"
    }

    private fun addRow(c: MatrixCursor, s: Session, path: String, e: Entry?) {
        val dir = e?.dir ?: true
        val name = e?.name ?: s.container.name
        var flags = 0
        if (!s.info.readOnly) {
            flags = flags or Document.FLAG_SUPPORTS_DELETE or Document.FLAG_SUPPORTS_RENAME
            flags = flags or if (dir) Document.FLAG_DIR_SUPPORTS_CREATE else Document.FLAG_SUPPORTS_WRITE
        }
        if (e == null) flags = flags and Document.FLAG_SUPPORTS_DELETE.inv() and Document.FLAG_SUPPORTS_RENAME.inv()
        c.newRow().apply {
            add(Document.COLUMN_DOCUMENT_ID, "${s.handle}|$path")
            add(Document.COLUMN_DISPLAY_NAME, name)
            add(Document.COLUMN_MIME_TYPE, mime(name, dir))
            add(Document.COLUMN_SIZE, if (dir) null else e?.size)
            add(Document.COLUMN_LAST_MODIFIED, e?.mtime?.takeIf { it > 0 }?.times(1000))
            add(Document.COLUMN_FLAGS, flags)
        }
    }

    private fun entry(s: Session, path: String): Entry? {
        if (path == "/") return null
        val r = Reply(QsCore.list(s.handle, parentOf(path)))
        if (!r.ok) throw FileNotFoundException(path)
        return parseEntries(r.json).firstOrNull { it.name == nameOf(path) } ?: throw FileNotFoundException(path)
    }

    override fun queryRoots(projection: Array<out String>?): Cursor {
        val c = MatrixCursor(projection ?: ROOT_COLUMNS)
        for (s in vaults()) {
            var flags = Root.FLAG_SUPPORTS_IS_CHILD or Root.FLAG_LOCAL_ONLY
            if (!s.info.readOnly) flags = flags or Root.FLAG_SUPPORTS_CREATE
            c.newRow().apply {
                add(Root.COLUMN_ROOT_ID, s.handle.toString())
                add(Root.COLUMN_DOCUMENT_ID, "${s.handle}|/")
                add(Root.COLUMN_TITLE, s.container.name)
                add(Root.COLUMN_SUMMARY, "QsCrypt · خزنة مفتوحة")
                add(Root.COLUMN_FLAGS, flags)
                add(Root.COLUMN_ICON, R.mipmap.ic_launcher)
                add(Root.COLUMN_AVAILABLE_BYTES, s.info.free.takeIf { it > 0 })
            }
        }
        context?.let { c.setNotificationUri(it.contentResolver, DocumentsContract.buildRootsUri(auth)) }
        return c
    }

    override fun queryDocument(documentId: String, projection: Array<out String>?): Cursor {
        val (s, path) = split(documentId)
        return MatrixCursor(projection ?: DOC_COLUMNS).also { addRow(it, s, path, entry(s, path)) }
    }

    override fun queryChildDocuments(parentDocumentId: String, projection: Array<out String>?, sortOrder: String?): Cursor {
        val (s, dir) = split(parentDocumentId)
        val c = MatrixCursor(projection ?: DOC_COLUMNS)
        val r = Reply(QsCore.list(s.handle, dir))
        if (r.ok) parseEntries(r.json).forEach { addRow(c, s, child(dir, it.name), it) }
        context?.let { c.setNotificationUri(it.contentResolver, DocumentsContract.buildChildDocumentsUri(auth, parentDocumentId)) }
        return c
    }

    override fun isChildDocument(parentDocumentId: String, documentId: String): Boolean {
        val (ps, pp) = runCatching { split(parentDocumentId) }.getOrNull() ?: return false
        val (s, p) = runCatching { split(documentId) }.getOrNull() ?: return false
        return ps.handle == s.handle && (pp == "/" || p.startsWith("$pp/"))
    }

    override fun openDocument(documentId: String, mode: String, signal: CancellationSignal?): ParcelFileDescriptor {
        val (s, path) = split(documentId)
        val ctx = context ?: throw FileNotFoundException(documentId)
        if (android.os.Build.VERSION.SDK_INT < 26) throw FileNotFoundException("Android 8 or later is needed")
        val sm = ctx.getSystemService(StorageManager::class.java)
        val writing = mode.contains('w')
        if (!writing) {
            val e = entry(s, path) ?: throw FileNotFoundException(path)
            return VaultProxy.open(ctx, s.handle, path, e.size) ?: throw FileNotFoundException(path)
        }
        if (s.info.readOnly) throw FileNotFoundException("the vault is read-only")
        // Written to memory, then into the vault when the other app closes the file.
        val keep = !mode.contains('t')
        val old = if (keep) runCatching { entry(s, path) }.getOrNull()?.let { QsCore.readFile(s.handle, path, MAX_WRITE) } else null
        return sm.openProxyFileDescriptor(
            ParcelFileDescriptor.parseMode(mode),
            object : ProxyFileDescriptorCallback() {
                var buf = old ?: ByteArray(0)
                var len = buf.size.toLong()

                override fun onGetSize(): Long = len

                override fun onRead(offset: Long, size: Int, data: ByteArray): Int {
                    if (offset >= len) return 0
                    val n = minOf(size.toLong(), len - offset).toInt()
                    System.arraycopy(buf, offset.toInt(), data, 0, n)
                    return n
                }

                override fun onWrite(offset: Long, size: Int, data: ByteArray): Int {
                    val end = offset + size
                    if (end > MAX_WRITE) throw ErrnoException("write", OsConstants.EFBIG)
                    if (end > buf.size) buf = buf.copyOf(maxOf(end.toInt(), buf.size * 2).coerceAtMost(MAX_WRITE.toInt()))
                    System.arraycopy(data, 0, buf, offset.toInt(), size)
                    len = maxOf(len, end)
                    return size
                }

                override fun onFsync() {}

                override fun onRelease() {
                    val data = buf.copyOf(len.toInt())
                    Call("fs.put").put("handle", s.handle).put("path", path).put("overwrite", true).blob("data", data).run()
                    data.fill(0)
                    buf.fill(0)
                    Jobs.importedTick++
                    runCatching { ctx.contentResolver.notifyChange(DocumentsContract.buildChildDocumentsUri(auth, "${s.handle}|${parentOf(path)}"), null) }
                }
            },
            handler(),
        )
    }

    override fun createDocument(parentDocumentId: String, mimeType: String, displayName: String): String {
        val (s, dir) = split(parentDocumentId)
        if (s.info.readOnly) throw FileNotFoundException("the vault is read-only")
        val path = child(dir, displayName)
        val r = if (mimeType == Document.MIME_TYPE_DIR) Reply(QsCore.mkdir(s.handle, path))
        else Call("fs.put").put("handle", s.handle).put("path", path).put("overwrite", false).blob("data", ByteArray(0)).run()
        if (!r.ok) throw FileNotFoundException(r.error)
        Jobs.importedTick++
        return "${s.handle}|$path"
    }

    override fun deleteDocument(documentId: String) {
        val (s, path) = split(documentId)
        val r = Reply(QsCore.remove(s.handle, path))
        if (!r.ok) throw FileNotFoundException(r.error)
        Jobs.importedTick++
    }

    override fun renameDocument(documentId: String, displayName: String): String {
        val (s, path) = split(documentId)
        val r = Reply(QsCore.rename(s.handle, path, displayName))
        if (!r.ok) throw FileNotFoundException(r.error)
        Jobs.importedTick++
        return "${s.handle}|${child(parentOf(path), displayName)}"
    }
}
