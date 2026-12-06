/**
 * אבטחת מערכות תוכנה – עבודה מספר 1, שאלה 3
 * מימוש בסיסי של RSA וחתימה דיגיטלית.
 *
 * כל ההודעות והמפתחות הם מספרים דצימליים (int).
 * החישובים הפנימיים נעשים ב-long כדי למנוע גלישה בזמן הכפל.
 */
public class RSA {

    // ===================== סעיף 3א =====================

    /**
     * (a) בודקת אם e הוא פרמטר תקין למפתח ציבורי עבור p ו-q.
     * e תקין אם p ו-q ראשוניים ושונים, 1 < e < phi(n), ו-gcd(e, phi(n)) = 1.
     *
     * @return 1 אם e תקין, 0 אחרת
     */
    public int checkPublicKey(int p, int q, int e) {
        if (!isPrime(p) || !isPrime(q) || p == q) {
            return 0;
        }
        long phi = (long) (p - 1) * (q - 1);
        if (e <= 1 || e >= phi) {
            return 0;
        }
        return gcd(e, phi) == 1 ? 1 : 0;
    }

    /**
     * (b) מחשבת את d, המפתח הפרטי: d * e ≡ 1 (mod phi(n)).
     * החישוב נעשה באלגוריתם אוקלידס המורחב.
     *
     * @return d, או -1 אם e אינו תקין
     */
    public int calculatePrivateKey(int p, int q, int e) {
        if (checkPublicKey(p, q, e) == 0) {
            return -1;
        }
        long phi = (long) (p - 1) * (q - 1);
        return (int) modInverse(e, phi);
    }

    /**
     * (c) הצפנת הודעה: c = m^k mod n.
     * בהצפנה רגילה (k, n) הוא המפתח הציבורי (e, n).
     */
    public int encryptMessage(int m, int k, int n) {
        return (int) modPow(m, k, n);
    }

    /**
     * (d) פיענוח הודעה: m = c^k mod n.
     * בפיענוח רגיל (k, n) הוא המפתח הפרטי (d, n).
     */
    public int decryptMessage(int c, int k, int n) {
        return (int) modPow(c, k, n);
    }

    // ===================== סעיף 3ב =====================

    /**
     * פונקציית הגיבוב: H(m) = m mod s.
     */
    private int hash(int m, int s) {
        return Math.floorMod(m, s);
    }

    /**
     * (e) יצירת חתימה: signature = H(m)^k mod n,
     * כאשר (k, n) הוא המפתח הפרטי של השולח (d, n).
     * זה מתאים לתרשים בסעיף 2א: מחשבים גיבוב ומצפינים אותו במפתח הפרטי.
     */
    public int createSignature(int m, int k, int n, int s) {
        return (int) modPow(hash(m, s), k, n);
    }

    /**
     * (f) אימות חתימה: מפענחים את החתימה במפתח הציבורי של השולח (e, n)
     * ומשווים לגיבוב שהמקבל מחשב בעצמו על ההודעה.
     *
     * @return 1 אם ההודעה אותנטית, 0 אחרת
     */
    public int validateSignature(int signature, int m, int k, int n, int s) {
        long decryptedHash = modPow(signature, k, n);
        long expectedHash = hash(m, s) % n;
        return decryptedHash == expectedHash ? 1 : 0;
    }

    // ===================== פונקציות עזר =====================

    /** חזקה מודולרית בשיטת ריבוע וכפל. */
    private long modPow(long base, long exp, long mod) {
        if (mod == 1) {
            return 0;
        }
        long result = 1;
        base = Math.floorMod(base, mod);
        while (exp > 0) {
            if ((exp & 1) == 1) {
                result = (result * base) % mod;
            }
            base = (base * base) % mod;
            exp >>= 1;
        }
        return result;
    }

    /** המחלק המשותף הגדול ביותר. */
    private long gcd(long a, long b) {
        while (b != 0) {
            long t = a % b;
            a = b;
            b = t;
        }
        return Math.abs(a);
    }

    /** הופכי מודולרי באמצעות אלגוריתם אוקלידס המורחב. */
    private long modInverse(long a, long mod) {
        long oldR = a, r = mod;
        long oldS = 1, s = 0;
        while (r != 0) {
            long quotient = oldR / r;
            long tmp = r;
            r = oldR - quotient * r;
            oldR = tmp;
            tmp = s;
            s = oldS - quotient * s;
            oldS = tmp;
        }
        return Math.floorMod(oldS, mod);
    }

    /** בדיקת ראשוניות פשוטה. */
    private boolean isPrime(int x) {
        if (x < 2) {
            return false;
        }
        for (int i = 2; (long) i * i <= x; i++) {
            if (x % i == 0) {
                return false;
            }
        }
        return true;
    }

    // ===================== הדגמה =====================

    public static void main(String[] args) {
        RSA rsa = new RSA();

        int p = 61, q = 53, e = 17;
        int n = p * q; // 3233

        System.out.println("checkPublicKey(61, 53, 17) = " + rsa.checkPublicKey(p, q, e));
        System.out.println("checkPublicKey(61, 53, 4)  = " + rsa.checkPublicKey(p, q, 4));

        int d = rsa.calculatePrivateKey(p, q, e);
        System.out.println("calculatePrivateKey = " + d);

        int m = 65;
        int c = rsa.encryptMessage(m, e, n);
        System.out.println("encryptMessage(65) = " + c);
        System.out.println("decryptMessage(" + c + ") = " + rsa.decryptMessage(c, d, n));

        int s = 1000;
        int msg = 123456;
        int sig = rsa.createSignature(msg, d, n, s);
        System.out.println("createSignature(123456) = " + sig);
        System.out.println("validateSignature(original) = " + rsa.validateSignature(sig, msg, e, n, s));
        System.out.println("validateSignature(changed)  = " + rsa.validateSignature(sig, msg + 1, e, n, s));
    }
}
