
// --- CHIAVI RSA ---
// caricaOGeneraChiavi()
//   se pubblica.txt e privata.txt esistono: li legge
//   altrimenti: genera la coppia a 2048 bit e salva i parametri
//     pubblica.txt -> n, e
//     privata.txt  -> n, d
// ricostruisce le chiavi (KeyFactory)

// --- AES ---
// generaChiaveAES(): password casuale + salt -> PBKDF2 -> chiave a 256 bit

// --- HASH ---
// calcolaSHA256(file): byte[]
// inEsadecimale(byte[]): String

// --- FILE ---
// leggiByte(percorso)
// scriviByte(percorso, dati)
import java.io.IOException;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.RSAPrivateKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.util.Base64;
import java.util.List;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;

    public class CryptoUtils {

        private static final Path PUBBLICA = Path.of("pubblica.txt");
        private static final Path PRIVATA = Path.of("privata.txt");

        // ---------- CHIAVI RSA ----------

        // Restituisce la coppia di chiavi: la legge dal disco o la crea la prima volta
        public static KeyPair caricaOGeneraChiavi() throws IOException, GeneralSecurityException {
            boolean esistePubblica = Files.exists(PUBBLICA);
            boolean esistePrivata = Files.exists(PRIVATA);

            if (esistePubblica && esistePrivata) {
                return caricaChiavi();
            }
            // Se ne manca solo una, ci fermiamo per non sovrascrivere l'altra
            if (esistePubblica || esistePrivata) {
                throw new IOException("Manca uno dei due file delle chiavi (pubblica.txt o privata.txt)");
            }
            return generaChiavi();
        }

        private static KeyPair generaChiavi() throws IOException, GeneralSecurityException {
            KeyPairGenerator generatore = KeyPairGenerator.getInstance("RSA");
            generatore.initialize(2048);
            KeyPair coppia = generatore.generateKeyPair();

            RSAPublicKey pubblica = (RSAPublicKey) coppia.getPublic();
            RSAPrivateKey privata = (RSAPrivateKey) coppia.getPrivate();

            // Riga 1: n (modulo). Riga 2: esponente (e oppure d)
            Files.write(PUBBLICA, List.of(
                    pubblica.getModulus().toString(),
                    pubblica.getPublicExponent().toString()));
            Files.write(PRIVATA, List.of(
                    privata.getModulus().toString(),
                    privata.getPrivateExponent().toString()));

            return coppia;
        }

        private static KeyPair caricaChiavi() throws IOException, GeneralSecurityException {
            List<String> datiPubblica = Files.readAllLines(PUBBLICA);
            List<String> datiPrivata = Files.readAllLines(PRIVATA);

            if (datiPubblica.size() < 2 || datiPrivata.size() < 2) {
                throw new IOException("File delle chiavi incompleto");
            }

            BigInteger n = new BigInteger(datiPubblica.get(0).trim());
            BigInteger e = new BigInteger(datiPubblica.get(1).trim());
            BigInteger nPrivata = new BigInteger(datiPrivata.get(0).trim());
            BigInteger d = new BigInteger(datiPrivata.get(1).trim());

            // KeyFactory ricostruisce gli oggetti chiave a partire dai numeri
            KeyFactory factory = KeyFactory.getInstance("RSA");
            PublicKey pubblica = factory.generatePublic(new RSAPublicKeySpec(n, e));
            PrivateKey privata = factory.generatePrivate(new RSAPrivateKeySpec(nPrivata, d));

            return new KeyPair(pubblica, privata);
        }

        // ---------- CHIAVE AES ----------

        // Crea una password casuale e da essa deriva una chiave AES a 256 bit
        public static SecretKey generaChiaveAES() throws GeneralSecurityException {
            SecureRandom random = new SecureRandom();

            byte[] byteCasuali = new byte[32];
            random.nextBytes(byteCasuali);
            char[] password = Base64.getEncoder().encodeToString(byteCasuali).toCharArray();

            byte[] salt = new byte[16];
            random.nextBytes(salt);

            // PBKDF2: password + salt, ripetuto 600000 volte, produce 256 bit
            PBEKeySpec specifica = new PBEKeySpec(password, salt, 600_000, 256);
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            byte[] chiave = factory.generateSecret(specifica).getEncoded();

            return new SecretKeySpec(chiave, "AES");
        }

        // ---------- HASH ----------

        // Legge il file a blocchi, così funziona anche con file grandi
        public static byte[] calcolaSHA256(Path file) throws IOException, NoSuchAlgorithmException {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");

            try (InputStream input = Files.newInputStream(file)) {
                byte[] blocco = new byte[4096];
                int letti;
                while ((letti = input.read(blocco)) != -1) {
                    digest.update(blocco, 0, letti);
                }
            }
            return digest.digest();
        }

        // Trasforma i byte in testo esadecimale (2 caratteri per byte)
        public static String inEsadecimale(byte[] dati) {
            StringBuilder testo = new StringBuilder();
            for (byte b : dati) {
                testo.append(String.format("%02x", b));
            }
            return testo.toString();
        }
    }

