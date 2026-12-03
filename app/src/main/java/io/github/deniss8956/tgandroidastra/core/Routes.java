package io.github.deniss8956.tgandroidastra.core;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

/** Only explicit, source-reviewed production Telegram destinations. */
final class Routes {
    static final int PORT = 443;
    static final String PATH = "/apiws";
    static boolean validDc(int dc) {
        return (dc >= 1 && dc <= 5) || dc == 203;
    }
    static List<String> hosts(int dc, boolean media) {
        if (!validDc(dc)) throw new IllegalArgumentException("Unsupported DC");
        int n = dc == 203 ? 2 : dc;
        String primary = "kws" + n + ".web.telegram.org";
        return media ? Arrays.asList("kws" + n + "-1.web.telegram.org", primary)
                     : Collections.singletonList(primary);
    }
    static boolean allowedHost(String host) {
        for (int dc = 1; dc <= 5; dc++) if (hosts(dc, true).contains(host)) return true;
        return false;
    }
    // Static address inherited from Flowseal v1.12.0, not a certificate exception.
    // DNS is tried first; the exact Telegram hostname is verified for both routes.
    static InetAddress reviewedAlternative(int dc) throws UnknownHostException {
        if (dc != 2 && dc != 4) return null;
        return InetAddress.getByAddress(new byte[]{(byte)149, (byte)154, (byte)167, (byte)220});
    }
    private Routes() {}
}
