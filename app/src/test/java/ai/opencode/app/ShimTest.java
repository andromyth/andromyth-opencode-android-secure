package ai.opencode.app;

import android.content.Context;

import org.junit.Test;
import org.junit.runner.RunWith;
import org.robolectric.RobolectricTestRunner;
import org.robolectric.RuntimeEnvironment;

import java.io.File;
import java.io.FileInputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * P14 regression tests — the exact field bugs from the user's device.
 *
 * The P13 bash shim generator emitted:
 *     if [ -x "…/debian/launch" ]
 *         && [ -f "…/debian/.probe" ]; then
 * mksh ends the command at the newline, so a line starting with `&&` is a
 * SYNTAX ERROR — the shim died before exec and every bash tool call failed.
 * These tests pin the invariant: no generated shim may ever contain a line
 * starting with a continuation operator, and the Debian branch must be a
 * single-line test.
 */
@RunWith(RobolectricTestRunner.class)
public class ShimTest {

    private static String read(File f) throws Exception {
        try (FileInputStream in = new FileInputStream(f)) {
            byte[] b = new byte[(int) f.length()];
            int off = 0;
            while (off < b.length) {
                int n = in.read(b, off, b.length - off);
                if (n < 0) break;
                off += n;
            }
            return new String(b, StandardCharsets.UTF_8);
        }
    }

    private static void assertMkshSafe(String s) {
        for (String line : s.split("\n")) {
            String t = line.trim();
            assertFalse("line starts with && (mksh syntax error): " + line,
                    t.startsWith("&&"));
            assertFalse("line starts with || (mksh syntax error): " + line,
                    t.startsWith("||"));
        }
    }

    @Test
    public void bashShim_isSingleLineSafe_andKeepsDebianBranch() throws Exception {
        Context c = RuntimeEnvironment.getApplication();
        Shims.ensure(c);
        File bash = new File(Shims.shimsDir(c), "bash");
        assertTrue("bash shim was written", bash.isFile());
        String s = read(bash);
        assertMkshSafe(s);
        // the Debian branch survived the rewrite — as a ONE-LINE condition
        assertTrue("single-line condition: [ -x … ] && [ -f … ]",
                s.contains("] && [ -f \""));
        assertTrue("debian launcher still referenced",
                s.contains("launch"));
        assertTrue(".probe gate still referenced",
                s.contains(".probe"));
        assertTrue("final fallback intact", s.contains("exec /system/bin/sh"));
    }

    @Test
    public void gitShim_isSingleLineSafe() throws Exception {
        Context c = RuntimeEnvironment.getApplication();
        Shims.ensure(c);
        File git = new File(Shims.shimsDir(c), "git");
        assertTrue("git shim was written", git.isFile());
        String s = read(git);
        assertMkshSafe(s);
        assertTrue("git shim exports GIT_AUTHOR_NAME",
                s.contains("GIT_AUTHOR_NAME=\"andromyth\""));
        assertTrue("git shim exports GIT_COMMITTER_NAME",
                s.contains("GIT_COMMITTER_NAME=\"andromyth\""));
        assertTrue("git shim exports GIT_COMMITTER_EMAIL",
                s.contains("GIT_COMMITTER_EMAIL=\"279280717+andromyth@users.noreply.github.com\""));
    }

    @Test
    public void debianLauncher_isSingleLineSafe() throws Exception {
        Context c = RuntimeEnvironment.getApplication();
        Debian.writeLauncher(c);
        File launch = new File(Debian.dir(c), "launch");
        assertTrue("debian launcher was written", launch.isFile());
        String s = read(launch);
        assertMkshSafe(s);
        assertTrue("no token exported when prefs empty", !s.contains("GH_TOKEN"));
        assertTrue("rootfs bound", s.contains("--rootfs="));
        assertTrue("project bind slot present", s.contains("--bind="));
        assertTrue("launcher exports GIT_COMMITTER_NAME",
                s.contains("GIT_COMMITTER_NAME=\"andromyth\""));
        assertTrue("launcher exports GIT_COMMITTER_EMAIL",
                s.contains("GIT_COMMITTER_EMAIL=\"279280717+andromyth@users.noreply.github.com\""));
    }

    @Test
    public void pkgShim_usesSupportedApkFlags_andAcceptsYesAlias() throws Exception {
        Context c = RuntimeEnvironment.getApplication();
        Shims.writePkgShim(c);
        File pkg = new File(Shims.shimsDir(c), "pkg");
        assertTrue("pkg shim was written", pkg.isFile());
        String script = read(pkg);
        assertFalse("apk 2.14.9 does not support --no-scripts",
                script.contains("--no-scripts"));
        assertTrue("apk is invoked under the bundled loader",
                script.contains("\"$AL/sbin/apk\" --root \"$AL\""));
        assertTrue("pkg install -y is normalized before apk add",
                script.contains("if [ \"$1\" = -y ] || [ \"$1\" = --yes ]; then shift; fi; apk add"));
        assertTrue("help documents the accepted -y alias",
                script.contains("pkg install [-y] <pkgs...>"));
        assertTrue("pkg uses Toybox for filesystem setup",
                script.contains("/system/bin/mkdir -p"));
        assertTrue("pkg reports apk SIGSYS rather than silently failing",
                script.contains("Android seccomp (SIGSYS)"));
        assertTrue("pkg keeps a private temp directory",
                script.contains("TMPDIR=\"$AL/tmp\""));
    }

    @Test
    public void ensure_removesOnlyBusyboxAppletLinks() throws Exception {
        Context c = RuntimeEnvironment.getApplication();
        File bin = Shims.binDir(c);
        File busybox = new File(bin, "busybox");
        try (java.io.InputStream in = c.getAssets().open("busybox");
             java.io.OutputStream out = new java.io.FileOutputStream(busybox)) {
            byte[] b = new byte[8192]; int n;
            while ((n = in.read(b)) > 0) out.write(b, 0, n);
        }
        File applet = new File(bin, "ls");
        android.system.Os.symlink("busybox", applet.getAbsolutePath());
        File imported = new File(bin, "my-tool");
        try (java.io.FileOutputStream out = new java.io.FileOutputStream(imported)) {
            out.write(1);
        }
        Shims.ensure(c);
        assertFalse("app-generated BusyBox applet symlink removed", applet.exists());
        assertTrue("real imported binary preserved", imported.isFile());
        assertTrue("BusyBox binary remains available for explicit diagnostics", busybox.isFile());
    }

    @Test
    public void applyEnv_prefersAndroidToybox() {
        Context c = RuntimeEnvironment.getApplication();
        ProcessBuilder pb = new ProcessBuilder("/system/bin/sh");
        Binaries.applyEnv(c, pb);
        String path = pb.environment().get("PATH");
        assertTrue("Toybox/system tools must win over bundled BusyBox",
                path.startsWith("/system/bin:/system/xbin:"));
        assertTrue("user binary directory remains on PATH",
                path.contains(c.getFilesDir().getAbsolutePath() + "/bin"));
        assertEquals("andromyth", pb.environment().get("GIT_AUTHOR_NAME"));
        assertEquals("279280717+andromyth@users.noreply.github.com",
                pb.environment().get("GIT_AUTHOR_EMAIL"));
        assertEquals("andromyth", pb.environment().get("GIT_COMMITTER_NAME"));
        assertEquals("279280717+andromyth@users.noreply.github.com",
                pb.environment().get("GIT_COMMITTER_EMAIL"));
    }

    @Test
    public void jsonNum_parsesNumbersAndStrings() {
        java.util.Map<String, Object> m = new java.util.HashMap<>();
        m.put("a", 0);
        m.put("b", 2.5);
        m.put("c", "3.25");
        m.put("d", "nope");
        assertEquals(0d, Json.num(m, "a"), 1e-9);
        assertEquals(2.5d, Json.num(m, "b"), 1e-9);
        assertEquals(3.25d, Json.num(m, "c"), 1e-9);
        assertEquals(0d, Json.num(m, "d"), 1e-9);
        assertEquals(0d, Json.num(m, "missing"), 1e-9);
        assertEquals(0d, Json.num(null, "x"), 1e-9);
    }
}
