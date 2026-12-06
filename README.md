# RSA וחתימה דיגיטלית ב-Java

אבטחת מערכות תוכנה – עבודה מספר 1, שאלה 3.

המחלקה `RSA` מממשת:

| שיטה | תפקיד |
| --- | --- |
| `checkPublicKey(p, q, e)` | 1 אם e תקין למפתח ציבורי (1 < e < φ(n), gcd(e, φ(n)) = 1), אחרת 0 |
| `calculatePrivateKey(p, q, e)` | d = e⁻¹ mod φ(n), באלגוריתם אוקלידס המורחב |
| `encryptMessage(m, k, n)` | m^k mod n |
| `decryptMessage(c, k, n)` | c^k mod n |
| `createSignature(m, k, n, s)` | (m mod s)^k mod n, עם המפתח הפרטי |
| `validateSignature(signature, m, k, n, s)` | 1 אם signature^k mod n שווה ל-m mod s, עם המפתח הציבורי |

## הרצה

```bash
javac RSA.java
java RSA
```

פלט צפוי עם p = 61, q = 53, e = 17:

```text
checkPublicKey(61, 53, 17) = 1
checkPublicKey(61, 53, 4)  = 0
calculatePrivateKey = 2753
encryptMessage(65) = 2790
decryptMessage(2790) = 65
createSignature(123456) = 814
validateSignature(original) = 1
validateSignature(changed)  = 0
```
