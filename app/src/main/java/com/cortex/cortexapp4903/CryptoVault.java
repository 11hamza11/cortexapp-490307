package com.cortex.cortexapp4903;

import android.annotation.SuppressLint;
import android.content.Context;
import android.os.Build;
import android.provider.Settings;
import android.util.Base64;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

public final class CryptoVault {
    private static final String ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    private static final String PUB_KEY_B64 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEqIhiETq6QCXIMhu/jXny8H+SnIkb0lVdejAme/qDBLd5NmCHVR1iAhFKCjpuY5jYtUXspE6vb//T2u70h2snhA==";
    private static final String APP_SALT = "5dbfe1fdb6204e713f102ab2b0c18696";

    private CryptoVault() {}

    @SuppressLint("HardwareIds")
    public static String getDeviceCode(Context ctx) {
        try {
            String aid = Settings.Secure.getString(ctx.getContentResolver(), Settings.Secure.ANDROID_ID);
            if (aid == null || aid.isEmpty()) aid = "FALLBACK_ID";
            String raw = aid + "|" + Build.BRAND + "|" + Build.MODEL + "|" + Build.HARDWARE + "|" + Build.BOARD + "|" + APP_SALT;
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] h = md.digest(raw.getBytes(StandardCharsets.UTF_8));
            for (int r = 0; r < 3; r++) {
                h = md.digest(h);
            }
            StringBuilder sb = new StringBuilder(14);
            for (int i = 0; i < 12; i++) {
                if (i == 4 || i == 8) sb.append('-');
                sb.append(ALPHABET.charAt((h[i] & 0xFF) % 32));
            }
            return sb.toString();
        } catch (Exception e) {
            return "ERR0-0000-0000";
        }
    }

    private static byte[] deriveWrapKey(String deviceCode, String pkg) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        byte[] h = md.digest(("CX-WRAP-V1|" + deviceCode + "|" + pkg + "|" + APP_SALT).getBytes(StandardCharsets.UTF_8));
        for (int i = 0; i < 2000; i++) {
            byte[] suffix = ("|" + i + "|" + deviceCode).getBytes(StandardCharsets.UTF_8);
            byte[] comb = new byte[h.length + suffix.length];
            System.arraycopy(h, 0, comb, 0, h.length);
            System.arraycopy(suffix, 0, comb, h.length, suffix.length);
            h = md.digest(comb);
        }
        return h;
    }

    public static String verifyAndDecryptHtml(Context ctx, String token) throws Exception {
        if (token == null || token.trim().isEmpty()) {
            throw new IllegalArgumentException("الرجاء إدخال رمز التفعيل.");
        }
        String[] parts = token.trim().split("\\.");
        if (parts.length != 4 || !"CX1".equals(parts[0])) {
            throw new IllegalArgumentException("صيغة رمز التفعيل غير صحيحة.");
        }
        String expiry = parts[1];
        String wrappedB64 = parts[2];
        String sigB64 = parts[3];

        if (!"LIFETIME".equals(expiry)) {
            String today = new SimpleDateFormat("yyyyMMdd", Locale.US).format(new Date());
            if (today.compareTo(expiry) > 0) {
                throw new IllegalArgumentException("انتهت صلاحية اشتراكك — تواصل معنا للتجديد.");
            }
        }

        String deviceCode = getDeviceCode(ctx);
        String pkg = ctx.getPackageName();
        String signedMsg = "CX1|" + deviceCode + "|" + pkg + "|" + expiry + "|" + wrappedB64;

        byte[] pubBytes = Base64.decode(PUB_KEY_B64, Base64.DEFAULT);
        PublicKey pubKey = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(pubBytes));
        Signature verifier = Signature.getInstance("SHA256withECDSA");
        verifier.initVerify(pubKey);
        verifier.update(signedMsg.getBytes(StandardCharsets.UTF_8));

        byte[] sigBytes = Base64.decode(sigB64, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        if (!verifier.verify(sigBytes)) {
            throw new SecurityException("رمز التفعيل غير صالح أو مخصص لجهاز آخر!");
        }

        byte[] wrapped = Base64.decode(wrappedB64, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
        if (wrapped.length != 32) {
            throw new SecurityException("مفتاح المحتوى تالف.");
        }
        byte[] wrapKey = deriveWrapKey(deviceCode, pkg);
        byte[] aesKey = new byte[32];
        for (int i = 0; i < 32; i++) {
            aesKey[i] = (byte) (wrapped[i] ^ wrapKey[i]);
        }

        InputStream is = ctx.getAssets().open("app.enc");
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = is.read(buf)) != -1) bos.write(buf, 0, n);
        is.close();
        byte[] encAll = bos.toByteArray();
        if (encAll.length < 28) throw new SecurityException("ملف التطبيق المشفر تالف.");

        byte[] iv = Arrays.copyOfRange(encAll, 0, 12);
        byte[] cipherBytes = Arrays.copyOfRange(encAll, 12, encAll.length);

        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(aesKey, "AES"), new GCMParameterSpec(128, iv));
        byte[] plainBytes = cipher.doFinal(cipherBytes);
        return new String(plainBytes, StandardCharsets.UTF_8);
    }
}
