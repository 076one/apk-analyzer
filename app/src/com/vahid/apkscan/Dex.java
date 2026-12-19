package com.vahid.apkscan;

import java.util.*;

/** Minimal DEX parser: strings, types, method refs, and per-method const-strings / invokes / type refs. */
public class Dex {
    public static class ClassInfo {
        public String name;
        public Set<Integer> invoked = new HashSet<Integer>();
        public Set<Integer> typeRefs = new HashSet<Integer>();
        public List<List<String>> methodStrings = new ArrayList<List<String>>();
    }

    final byte[] b;
    public String[] strings = new String[0];
    public String[] types = new String[0];
    int[] mClass = new int[0], mName = new int[0];
    public List<ClassInfo> classes = new ArrayList<ClassInfo>();
    int pos;

    static final int[] W = new int[256];
    static {
        Arrays.fill(W, 1);
        int[][] r = {
            {0x02,2},{0x03,3},{0x05,2},{0x06,3},{0x08,2},{0x09,3},{0x13,2},{0x14,3},{0x15,2},{0x16,2},{0x17,3},{0x18,5},{0x19,2},
            {0x1a,2},{0x1b,3},{0x1c,2},{0x1f,2},{0x20,2},{0x22,2},{0x23,2},{0x24,3},{0x25,3},{0x26,3},{0x29,2},{0x2a,3},{0x2b,3},{0x2c,3},
            {0xfa,4},{0xfb,4},{0xfc,3},{0xfd,3},{0xfe,2},{0xff,2}};
        for (int[] x : r) W[x[0]] = x[1];
        for (int i = 0x2d; i <= 0x3d; i++) W[i] = 2;
        for (int i = 0x44; i <= 0x6d; i++) W[i] = 2;
        for (int i = 0x6e; i <= 0x72; i++) W[i] = 3;
        for (int i = 0x74; i <= 0x78; i++) W[i] = 3;
        for (int i = 0x90; i <= 0xaf; i++) W[i] = 2;
        for (int i = 0xd0; i <= 0xe2; i++) W[i] = 2;
    }

    public Dex(byte[] data) {
        b = data;
        try { parse(); } catch (Throwable t) { }
    }

    int u1(int o) { return b[o] & 0xff; }
    int u2(int o) { return (b[o] & 0xff) | ((b[o + 1] & 0xff) << 8); }
    int u4(int o) { return u2(o) | (u2(o + 2) << 16); }
    int uleb() { int r = 0, s = 0, c; do { c = b[pos++] & 0xff; r |= (c & 0x7f) << s; s += 7; } while ((c & 0x80) != 0 && s < 35); return r; }

    void parse() {
        int sSize = u4(0x38), sOff = u4(0x3C), tSize = u4(0x40), tOff = u4(0x44);
        int mSize = u4(0x58), mOff = u4(0x5C), cSize = u4(0x60), cOff = u4(0x64);
        strings = new String[sSize];
        for (int i = 0; i < sSize; i++) {
            try { pos = u4(sOff + i * 4); int len = uleb(); strings[i] = mutf8(pos, len); } catch (Throwable e) { strings[i] = ""; }
        }
        types = new String[tSize];
        for (int i = 0; i < tSize; i++) { try { types[i] = strings[u4(tOff + i * 4)]; } catch (Throwable e) { types[i] = ""; } }
        mClass = new int[mSize]; mName = new int[mSize];
        for (int i = 0; i < mSize; i++) { int o = mOff + i * 8; mClass[i] = u2(o); mName[i] = u4(o + 4); }
        for (int i = 0; i < cSize; i++) { try { parseClass(cOff + i * 32); } catch (Throwable e) { } }
    }

    String mutf8(int p, int len) {
        char[] c = new char[len]; int n = 0;
        while (n < len) {
            int a = b[p++] & 0xff;
            if (a < 0x80) c[n++] = (char) a;
            else if ((a & 0xe0) == 0xc0) { int x = b[p++] & 0x3f; c[n++] = (char) (((a & 0x1f) << 6) | x); }
            else if ((a & 0xf0) == 0xe0) { int x = b[p++] & 0x3f, y = b[p++] & 0x3f; c[n++] = (char) (((a & 0x0f) << 12) | (x << 6) | y); }
            else c[n++] = '?';
        }
        return new String(c, 0, n);
    }

    public String methodRef(int idx) {
        try { return types[mClass[idx]] + "->" + strings[mName[idx]]; } catch (Throwable e) { return ""; }
    }
    public String methodClass(int idx) {
        try { return types[mClass[idx]]; } catch (Throwable e) { return ""; }
    }
    public String type(int idx) {
        try { return types[idx]; } catch (Throwable e) { return ""; }
    }

    void parseClass(int o) {
        ClassInfo ci = new ClassInfo();
        ci.name = types[u4(o)];
        classes.add(ci);
        int cdo = u4(o + 24);
        if (cdo == 0) return;
        pos = cdo;
        int sf = uleb(), inf = uleb(), dm = uleb(), vm = uleb();
        for (int i = 0; i < sf + inf; i++) { uleb(); uleb(); }
        int[] counts = {dm, vm};
        for (int c : counts) {
            int idx = 0;
            for (int i = 0; i < c; i++) {
                idx += uleb(); uleb(); int code = uleb();
                if (code != 0) { int save = pos; try { scanCode(ci, code); } catch (Throwable e) { } pos = save; }
            }
        }
    }

    void scanCode(ClassInfo ci, int co) {
        int size = u4(co + 12);
        int p = co + 16, end = p + size * 2;
        if (end > b.length) end = b.length;
        List<String> ms = new ArrayList<String>();
        while (p < end - 1) {
            int op = u1(p), w;
            if (op == 0) {
                int hi = u1(p + 1);
                if (hi == 1) w = 4 + u2(p + 2) * 2;
                else if (hi == 2) w = 2 + u2(p + 2) * 4;
                else if (hi == 3) { int ew = u2(p + 2); long n = u4(p + 4) & 0xffffffffL; w = (int) (4 + (n * ew + 1) / 2); }
                else w = 1;
            } else {
                w = W[op];
                if (op == 0x1a) ms.add(strings[u2(p + 2)]);
                else if (op == 0x1b) ms.add(strings[u4(p + 2)]);
                else if ((op >= 0x6e && op <= 0x72) || (op >= 0x74 && op <= 0x78) || op == 0xfa || op == 0xfb) ci.invoked.add(u2(p + 2));
                else if (op == 0x1c || op == 0x22) ci.typeRefs.add(u2(p + 2));
            }
            if (w <= 0) w = 1;
            p += w * 2;
        }
        if (!ms.isEmpty()) ci.methodStrings.add(ms);
    }
}
