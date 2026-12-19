package com.vahid.apkscan;

import java.util.HashMap;

/** Tiny translation layer: Persian source strings -> English / Simplified Chinese. */
public class L {
    public static String lang = "fa";
    static final HashMap<String, String[]> M = new HashMap<String, String[]>();
    static { Tr.fill(M); }
    public static String T(String fa) {
        if ("fa".equals(lang) || fa == null) return fa;
        String[] v = M.get(fa);
        if (v == null) return fa;
        return "zh".equals(lang) ? v[1] : v[0];
    }
    public static boolean rtl() { return "fa".equals(lang); }
}
