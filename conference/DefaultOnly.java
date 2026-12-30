// SPDX-License-Identifier: Apache-2.0
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.HexFormat;

// Deliberately no context parameter. Scope is the call path, not the JDK.
public final class DefaultOnly {
    public static void main(String[] args) throws Exception {
        var in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.US_ASCII));
        var hex = HexFormat.of();
        String line;
        while ((line = in.readLine()) != null) {
            String[] x = line.split("\\t", -1);
            if (x.length != 11) throw new IllegalArgumentException("bad record");
            String prefix = String.join("\t", x[0], x[1], x[2], "sun");
            if (!x[9].isEmpty()) {
                System.out.println(prefix + "\t-\tnone\tnot_run");
                continue;
            }
            byte[] encoded = hex.parseHex(x[10] + x[6]);
            var key = KeyFactory.getInstance(x[3], "SUN").generatePublic(new X509EncodedKeySpec(encoded));
            if (!Arrays.equals(encoded, key.getEncoded())) throw new IllegalStateException("key");
            var msg = hex.parseHex(x[7]);
            var sig = hex.parseHex(x[8]);
            String tuple = "[\"" + x[3] + "\",\"" + x[6] + "\",\"" + hex.formatHex(msg)
                         + "\",\"" + hex.formatHex(sig) + "\",\"\"]";
            String fp = hex.formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(tuple.getBytes(StandardCharsets.US_ASCII)));
            if (!fp.equals(x[4])) throw new IllegalStateException("fingerprint");
            var op = Signature.getInstance(x[3], "SUN");
            op.initVerify(key);
            op.update(msg);
            String result;
            try {
                result = op.verify(sig) ? "accept" : "reject";
            } catch (java.security.SignatureException ex) {
                result = "error";
            }
            System.out.println(prefix + "\t" + fp + "\tdefault\t" + result);
        }
    }
}
