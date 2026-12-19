package com.vahid.apkscan;

import java.nio.charset.Charset;
import java.util.*;

/** Reads the string pool of a binary AndroidManifest.xml. */
public class Axml {
    static int u2(byte[] a, int o) { return (a[o] & 0xff) | ((a[o + 1] & 0xff) << 8); }
    static int u4(byte[] a, int o) { return u2(a, o) | (u2(a, o + 2) << 16); }

    public static List<String> strings(byte[] a) {
        List<String> list = new ArrayList<String>();
        try {
            int o = 8;
            if (u2(a, o) != 1) return list;
            int hs = u2(a, o + 2);
            int cnt = u4(a, o + 8);
            int flags = u4(a, o + 16);
            int strStart = u4(a, o + 20);
            boolean utf8 = (flags & 0x100) != 0;
            Charset U8 = Charset.forName("UTF-8");
            for (int i = 0; i < cnt && i < 20000; i++) {
                try {
                    int so = u4(a, o + hs + i * 4);
                    int p = o + strStart + so;
                    if (utf8) {
                        int l = a[p] & 0xff; p += (l & 0x80) != 0 ? 2 : 1;
                        int bl = a[p] & 0xff;
                        if ((bl & 0x80) != 0) { bl = ((bl & 0x7f) << 8) | (a[p + 1] & 0xff); p += 2; } else p += 1;
                        list.add(new String(a, p, bl, U8));
                    } else {
                        int l = u2(a, p); p += 2;
                        if ((l & 0x8000) != 0) { l = ((l & 0x7fff) << 16) | u2(a, p); p += 2; }
                        char[] c = new char[l];
                        for (int k = 0; k < l; k++) c[k] = (char) u2(a, p + k * 2);
                        list.add(new String(c));
                    }
                } catch (Throwable t) { }
            }
        } catch (Throwable t) { }
        return list;
    }
}
