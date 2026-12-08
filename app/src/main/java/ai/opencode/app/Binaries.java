package ai.opencode.app;

import android.content.Context;
import android.net.Uri;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.security.MessageDigest;
import java.util.concurrent.TimeUnit;

/**
 * Binary / credential file management for the P1 skeleton.
 *
 * Layout under app-private storage (all writable by us, exec verified by P0):
 *   filesDir/opencode                    — the 175 MB opencode binary (mode 755)
 *   filesDir/home/                       — $HOME handed to the opencode process
 *     home/.local/share/opencode/auth.json   — provider credentials
 *     home/.config/opencode/opencode.json    — server / model config
 */
public final class Binaries {

    private Binaries() {}

    public static File binaryFile(Context c) {
        return new File(c.getFilesDir(), "opencode");
    }

    /** Ready = present + valid ELF (the only gate the server needs). */
    public static boolean binaryReady(Context c) {
        File b = binaryFile(c);
        return b.exists() && isElf(b);
    }

    /**
     * P6: extract the opencode binary BUNDLED in the APK (asset oc_pkg.bin —
     * the same opencode-linux-arm64 tarball, renamed so aapt2 cannot
     * decompress or rename it). Fresh installs skip the SAF import dance
     * entirely. Throws on any failure so the UI can show a real error.
     *
     * P36 hardening: the bundled asset goes by known names and the
     * candidate order is a PINNED pure rule (pickAssetName). History:
     * the v0.34/v0.35 builds accidentally packaged the tarball as
     * n.bin while the code only read oc_pkg.bin — fresh installs could
     * not boot the sandbox. The chain tolerates any of the three names
     * so a packaging slip can never brick the first boot again.
     */
    static final String[] ASSET_CANDIDATES = {"oc_pkg.bin", "oc_pkg", "n.bin"};

    /** First bundled-asset name present in the APK, or null. (pure, pinned) */
    static String pickAssetName(java.util.Set<String> available) {
        for (String cand : ASSET_CANDIDATES)
            if (available.contains(cand)) return cand;
        return null;
    }

    public static void extractBundled(Context c, TarGz.Progress cb) throws IOException {
        File bin = binaryFile(c);
        if (bin.exists()) bin.delete();
        InputStream in;
        String name;
        try {
            name = pickAssetName(new java.util.HashSet<>(
                    java.util.Arrays.asList(c.getAssets().list(""))));
            if (name == null) throw new IOException("no candidate");
            in = c.getAssets().open(name);
        } catch (Exception e) {
            throw new IOException("bundled package missing from APK");
        }
        boolean gz;
        try {
            byte[] m = new byte[2];
            int n = in.read(m);
            gz = (n == 2 && m[0] == 0x1f && m[1] == (byte) 0x8b);
            in.close();
            in = c.getAssets().open(name);
        } catch (IOException e) {
            throw new IOException("cannot read bundled package");
        }
        try (InputStream src = in) {
            TarGz.extractAll(src, c.getFilesDir(), gz, cb);
        }
        if (!isElf(bin))
            throw new IOException("bundled package did not produce an ELF binary");
        makeExec(bin);
    }

    public static File homeDir(Context c) {
        File f = new File(c.getFilesDir(), "home");
        if (!f.exists()) f.mkdirs();
        return f;
    }

    public static File authFile(Context c) {
        File d = new File(homeDir(c), ".local/share/opencode");
        if (!d.exists()) d.mkdirs();
        return new File(d, "auth.json");
    }

    public static File configFile(Context c) {
        File d = new File(homeDir(c), ".config/opencode");
        if (!d.exists()) d.mkdirs();
        return new File(d, "opencode.json");
    }

    /** Global OpenCode skill location inside the app-private HOME. */
    static File mobileAgenticSkillFile(Context c) {
        return new File(homeDir(c),
                ".config/opencode/skills/mobile-agentic-master/SKILL.md");
    }

    /**
     * Install the bundled Mobile Agentic Master skill on first server start.
     * Existing files are preserved so user customizations are never replaced.
     */
    static void installMobileAgenticSkill(Context c) throws IOException {
        File target = mobileAgenticSkillFile(c);
        if (target.isFile()) return;
        if (target.exists())
            throw new IOException("skill destination exists but is not a file");
        File parent = target.getParentFile();
        if (!parent.isDirectory() && !parent.mkdirs() && !parent.isDirectory())
            throw new IOException("cannot create OpenCode skills directory");
        File tmp = new File(parent, "SKILL.md.tmp");
        try (InputStream in = c.getAssets().open("mobile-agentic-master/SKILL.md");
             OutputStream out = new FileOutputStream(tmp)) {
            byte[] buffer = new byte[8192];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
        }
        if (target.exists()) {
            tmp.delete();
            return;
        }
        if (!tmp.renameTo(target)) {
            tmp.delete();
            throw new IOException("cannot install Mobile Agentic Master skill");
        }
    }

    /** Stream a SAF Uri into dst; returns bytes written. */
    public static long copyFromUri(Context c, Uri uri, File dst) throws IOException {
        File tmp = new File(dst.getParentFile(), dst.getName() + ".part");
        InputStream in = c.getContentResolver().openInputStream(uri);
        if (in == null) throw new IOException("cannot open " + uri);
        long total = 0;
        try (OutputStream out = new FileOutputStream(tmp)) {
            byte[] buf = new byte[1024 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) { out.write(buf, 0, n); total += n; }
        } finally {
            try { in.close(); } catch (IOException ignored) {}
        }
        if (dst.exists()) dst.delete();
        if (!tmp.renameTo(dst)) {
            tmp.delete();
            throw new IOException("rename failed");
        }
        return total;
    }

    public static boolean isElf(File f) {
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] m = new byte[4];
            if (in.read(m) != 4) return false;
            return m[0] == 0x7f && m[1] == 'E' && m[2] == 'L' && m[3] == 'F';
        } catch (IOException e) {
            return false;
        }
    }

    /** chmod 755 via /system/bin/sh — the exact pattern the P0 probe verified. */
    public static void makeExec(File f) throws IOException {
        Process p = new ProcessBuilder("sh", "-c", "chmod 755 " + f.getAbsolutePath()).start();
        try {
            if (!p.waitFor(10, TimeUnit.SECONDS)) { p.destroy(); throw new IOException("chmod timeout"); }
            if (p.exitValue() != 0) throw new IOException("chmod exit " + p.exitValue());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("chmod interrupted");
        }
    }

    /** First 16 hex chars of the file's sha256 — enough to fingerprint on screen. */
    public static String sha256(File f) {
        try (FileInputStream in = new FileInputStream(f)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[1024 * 1024];
            int n;
            while ((n = in.read(buf)) > 0) md.update(buf, 0, n);
            byte[] d = md.digest();
            StringBuilder b = new StringBuilder();
            for (int i = 0; i < 8; i++) b.append(String.format("%02x", d[i]));
            return b.toString();
        } catch (Exception e) {
            return "?";
        }
    }

    /**
     * P28: sha256 with a (len, mtime) memo in prefs. The cold-boot path
     * printed the binary's sha on EVERY launch — a full read+hash of a
     * ~175 MB file sitting between the user and the server spawn. The hash
     * only changes when the binary itself changes (app update / re-import),
     * so: same len+mtime → the memo answers from prefs (one stat, no read);
     * anything else → recompute once and restamp. Diagnostics keeps showing
     * the REAL current value — the memo is invalidated by any file change,
     * so it is the real value by construction.
     */
    public static String sha256Cached(Context c, File f) {
        try {
            long len = f.length(), mt = f.lastModified();
            android.content.SharedPreferences p =
                    c.getSharedPreferences("oc", Context.MODE_PRIVATE);
            if (p.getLong("sha_len", -1) == len
                    && p.getLong("sha_mt", -1) == mt) {
                String v = p.getString("sha_val", null);
                if (v != null) return v;
            }
            String v = sha256(f);
            p.edit().putLong("sha_len", len)
                    .putLong("sha_mt", mt)
                    .putString("sha_val", v).apply();
            return v;
        } catch (Exception e) {
            return sha256(f);              // memo trouble → the honest path
        }
    }

    public static String human(long bytes) {
        if (bytes >= 1024L * 1024 * 1024) return String.format("%.1f GB", bytes / 1073741824.0);
        if (bytes >= 1024L * 1024) return String.format("%.0f MB", bytes / 1048576.0);
        return String.format("%.0f KB", bytes / 1024.0);
    }

    /**
     * Run `opencode --version` with the same environment ServerService uses,
     * capture stdout. Null on failure. (P0 probe verified this path: 1412 ms.)
     */
    public static String probeVersion(Context c, File bin) {
        try {
            ProcessBuilder pb = new ProcessBuilder(bin.getAbsolutePath(), "--version");
            pb.redirectErrorStream(true);
            applyEnv(c, pb);
            Process p = pb.start();
            String out = Api.readAll(p.getInputStream());
            if (!p.waitFor(20, TimeUnit.SECONDS)) { p.destroy(); return null; }
            if (p.exitValue() != 0) return null;
            out = out.trim();
            return out.isEmpty() ? null : out.split("\n")[0].trim();
        } catch (Exception e) {
            return null;
        }
    }

    /** Stable per-project namespace for OpenCode's mutable data store. */
    static String projectStorageKey(File projectDir) throws IOException {
        if (projectDir == null) throw new IOException("project directory is null");
        String canonical = projectDir.getCanonicalPath();
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256")
                    .digest(canonical.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            StringBuilder key = new StringBuilder(64);
            for (byte b : digest) key.append(String.format(java.util.Locale.US, "%02x", b & 0xff));
            return key.toString();
        } catch (Exception e) {
            throw new IOException("cannot identify project storage", e);
        }
    }

    /**
     * Separate OpenCode's sessions/storage/cache for each project while
     * retaining the app-managed shared credentials and config.
     *
     * OpenCode stores mutable session data below XDG_DATA_HOME/opencode.
     * auth.json remains the app's single shared credential file via a
     * private symlink; project storage itself never falls back to global HOME.
     */
    public static void applyProjectEnv(Context c, ProcessBuilder pb, File projectDir)
            throws IOException {
        if (projectDir == null || !projectDir.isDirectory())
            throw new IOException("selected project directory is unavailable");
        File state = new File(new File(c.getFilesDir(), "project-state"),
                projectStorageKey(projectDir));
        File projectHome = new File(state, "home");
        File data = new File(state, "data");
        File cache = new File(state, "cache");
        File tmp = new File(state, "tmp");
        File status = new File(state, "state");
        for (File dir : new File[]{projectHome, data, cache, tmp, status}) {
            if (!dir.isDirectory() && !dir.mkdirs() && !dir.isDirectory())
                throw new IOException("cannot create project state directory: " + dir);
        }

        File opencode = new File(data, "opencode");
        if (!opencode.isDirectory() && !opencode.mkdirs() && !opencode.isDirectory())
            throw new IOException("cannot create project OpenCode data directory");
        File sharedAuth = authFile(c);
        if (!sharedAuth.exists()) {
            try (OutputStream out = new FileOutputStream(sharedAuth)) {
                out.write("{}".getBytes(java.nio.charset.StandardCharsets.UTF_8));
            }
        }
        File projectAuth = new File(opencode, "auth.json");
        if (!projectAuth.exists()) {
            try {
                android.system.Os.symlink(sharedAuth.getAbsolutePath(),
                        projectAuth.getAbsolutePath());
            } catch (Exception e) {
                throw new IOException("cannot link shared OpenCode credentials", e);
            }
        }

        java.util.Map<String, String> env = pb.environment();
        env.put("HOME", projectHome.getAbsolutePath());
        env.put("XDG_DATA_HOME", data.getAbsolutePath());
        env.put("XDG_CACHE_HOME", cache.getAbsolutePath());
        env.put("XDG_STATE_HOME", status.getAbsolutePath());
        env.put("TMPDIR", tmp.getAbsolutePath());
    }

    /** Build the process environment opencode expects inside the app sandbox. */
    public static void applyEnv(Context c, ProcessBuilder pb) {
        String home = homeDir(c).getAbsolutePath();
        String files = c.getFilesDir().getAbsolutePath();
        java.util.Map<String, String> e = pb.environment();
        e.put("HOME", home);
        e.put("TMPDIR", c.getCacheDir().getAbsolutePath());
        // Official native runtime libraries are extracted into app-private storage with the CLI.
        File nativeDir = new File(c.getFilesDir(), "lib");
        if (nativeDir.isDirectory()) {
            String inheritedLibraryPath = e.get("LD_LIBRARY_PATH");
            e.put("LD_LIBRARY_PATH", nativeDir.getAbsolutePath()
                    + ((inheritedLibraryPath == null || inheritedLibraryPath.isEmpty())
                    ? "" : File.pathSeparator + inheritedLibraryPath));
            File opentui = new File(nativeDir, "libopentui.so");
            if (opentui.isFile()) e.put("OPENTUI_LIB_PATH", opentui.getAbsolutePath());
            else e.remove("OPENTUI_LIB_PATH");
            File fff = new File(nativeDir, "libfff_c.so");
            if (fff.isFile()) e.put("FFF_C_LIB", fff.getAbsolutePath());
            else e.remove("FFF_C_LIB");
        }
        // Android Toybox first: this device's inherited seccomp policy kills
        // BusyBox applets. User-imported binaries and app shims remain available.
        // P42: build the CA bundle FIRST so shim generation can point at it.
        String caPem = CaBundle.ensure(c);
        Shims.ensure(c);
        e.put("PATH", "/system/bin:/system/xbin:" + files + "/bin:"
                + files + "/wrappers:" + files + "/shims:" + files);
        e.put("XDG_DATA_HOME", home + "/.local/share");
        e.put("XDG_CONFIG_HOME", home + "/.config");
        e.put("XDG_CACHE_HOME", home + "/.cache");
        Debian.applyGitIdentityEnv(e);
        // P42 TLS truth: export the standard CA variables for every tool
        // family in the shell (curl / git / python / pip / node / npm).
        // The field failure had NONE of these — every https call died and
        // the agent burned sessions probing the broken environment.
        if (caPem != null) {
            e.put("SSL_CERT_FILE", caPem);
            e.put("SSL_CERT_DIR", home + "/etc/ssl");
            e.put("CURL_CA_BUNDLE", caPem);
            e.put("REQUESTS_CA_BUNDLE", caPem);
            e.put("GIT_SSL_CAINFO", caPem);
            e.put("NODE_EXTRA_CA_CERTS", caPem);
            e.put("NPM_CONFIG_CAFILE", caPem);
            e.put("PIP_CERT", caPem);
        }
        // P9: alpine toolkit — refresh the musl-world proxy file when ready;
        // otherwise kick a one-shot background extraction (never blocks spawn).
        try {
            if (Sandbox.ready(c)) Sandbox.refreshProxy(c);
            else Sandbox.ensureAsync(c);
        } catch (Exception ignored) {}
        // P7 DNS: the bundled binary is a bionic/NDK Android build (interpreter
        // /system/bin/linker64 — verified), so it uses netd DNS natively, like
        // every Termux program. The local CONNECT proxy is an OPT-IN escape
        // hatch (Diagnostics → "DNS bridge") for devices with exotic DNS/VPN
        // setups; it is OFF by default so provider traffic takes the direct,
        // proven path.
        boolean bridge = c.getSharedPreferences("oc", Context.MODE_PRIVATE)
                .getBoolean("dns_bridge", false);
        if (bridge) {
            int pp = ProxyServer.ensureStarted(c);
            if (pp > 0) {
                String px = "http://127.0.0.1:" + pp;
                boolean lanDirect = c.getSharedPreferences("oc", Context.MODE_PRIVATE)
                        .getBoolean("lan_direct", true);
                // CIDR NO_PROXY bypass is honored by current curl and several
                // common HTTP clients; it does not alter raw TCP/UDP routing.
                String no = lanDirect
                        ? "127.0.0.1,localhost,::1,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,169.254.0.0/16"
                        : "127.0.0.1,localhost,::1";
                e.put("HTTPS_PROXY", px); e.put("https_proxy", px);
                e.put("HTTP_PROXY", px);  e.put("http_proxy", px);
                e.put("ALL_PROXY", px);   e.put("all_proxy", px);
                e.put("NO_PROXY", no);    e.put("no_proxy", no);
            }
        }
    }
}
