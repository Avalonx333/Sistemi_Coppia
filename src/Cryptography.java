import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.*;
import java.util.Arrays;
import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.IllegalBlockSizeException;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

// Qui ci sono le tre funzionalità richieste
public class Cryptography {

    // Tipo di cifratura usata con RSA per proteggere la chiave AES
    private static final String RSA_CHIAVE = "RSA/ECB/OAEPWithSHA-256AndMGF1Padding";
    // Tipo di cifratura RSA usata per la firma
    private static final String RSA_FIRMA = "RSA/ECB/PKCS1Padding";
    // AES in modalità GCM: cifra e si accorge se i dati vengono modificati
    private static final String AES = "AES/GCM/NoPadding";

    // ==================== 1. CIFRATURA IBRIDA ====================

    public static void cifraFile(Path file, PublicKey pubblica)
            throws IOException, GeneralSecurityException {

        // Leggo il contenuto del file originale
        byte[] contenuto = Files.readAllBytes(file);

        // Creo una nuova chiave AES
        SecretKey chiaveAES = CryptoUtils.generaChiaveAES();

        // Cifro la chiave AES con la chiave PUBBLICA RSA
        Cipher rsa = Cipher.getInstance(RSA_CHIAVE);
        rsa.init(Cipher.ENCRYPT_MODE, pubblica);
        byte[] chiaveCifrata = rsa.doFinal(chiaveAES.getEncoded());

        // L'IV è un numero casuale di 12 byte: non è segreto, ma cambia ogni volta
        byte[] iv = new byte[12];
        new SecureRandom().nextBytes(iv);

        // Cifro il file con AES (128 = lunghezza in bit del codice di controllo)
        Cipher aes = Cipher.getInstance(AES);
        aes.init(Cipher.ENCRYPT_MODE, chiaveAES, new GCMParameterSpec(128, iv));
        byte[] datiCifrati = aes.doFinal(contenuto);

        // Unisco IV e dati cifrati: prima i 12 byte dell'IV, poi il resto
        byte[] risultato = new byte[iv.length + datiCifrati.length];
        System.arraycopy(iv, 0, risultato, 0, iv.length);
        System.arraycopy(datiCifrati, 0, risultato, iv.length, datiCifrati.length);

        // Salvo la chiave cifrata (.key) e il file cifrato (.enc)
        Files.write(file.resolveSibling(file.getFileName() + ".key"), chiaveCifrata);
        Files.write(file.resolveSibling(file.getFileName() + ".enc"), risultato);
    }

    // "file" è il nome ORIGINALE (es. prova.txt): .key e .enc li trovo da solo
    public static Path decifraFile(Path file, PrivateKey privata)
            throws IOException, GeneralSecurityException {

        byte[] chiaveCifrata = Files.readAllBytes(file.resolveSibling(file.getFileName() + ".key"));
        byte[] dati = Files.readAllBytes(file.resolveSibling(file.getFileName() + ".enc"));

        // Recupero la chiave AES usando la chiave PRIVATA RSA
        Cipher rsa = Cipher.getInstance(RSA_CHIAVE);
        rsa.init(Cipher.DECRYPT_MODE, privata);
        SecretKey chiaveAES = new SecretKeySpec(rsa.doFinal(chiaveCifrata), "AES");

        // Separo l'IV (primi 12 byte) dai dati cifrati
        byte[] iv = Arrays.copyOfRange(dati, 0, 12);
        byte[] datiCifrati = Arrays.copyOfRange(dati, 12, dati.length);

        Cipher aes = Cipher.getInstance(AES);
        aes.init(Cipher.DECRYPT_MODE, chiaveAES, new GCMParameterSpec(128, iv));
        byte[] contenuto = aes.doFinal(datiCifrati);

        // Salvo con un altro nome per non sovrascrivere l'originale
        Path uscita = file.resolveSibling("decifrato_" + file.getFileName());
        Files.write(uscita, contenuto);
        return uscita;
    }

    // ==================== 2. CONTROLLO MALWARE ====================

    // Restituisce true se l'hash del file è nell'elenco dei malevoli
    public static boolean verificaMalware(Path file, Path elenco)
            throws IOException, GeneralSecurityException {

        String hash = CryptoUtils.inEsadecimale(CryptoUtils.calcolaSHA256(file));
        System.out.println("SHA-256: " + hash);

        // Confronto con ogni riga dell'elenco
        for (String riga : Files.readAllLines(elenco)) {
            // trim toglie gli spazi, IgnoreCase ignora maiuscole/minuscole
            if (riga.trim().equalsIgnoreCase(hash)) {
                return true;
            }
        }
        return false;
    }

    // ==================== 3. FIRMA DIGITALE ====================

    public static void firmaFile(Path file, PrivateKey privata, Path fileFirma)
            throws IOException, GeneralSecurityException {

        // Calcolo l'hash del documento
        byte[] hash = CryptoUtils.calcolaSHA256(file);

        // La firma è l'hash cifrato con la chiave PRIVATA
        Cipher rsa = Cipher.getInstance(RSA_FIRMA);
        rsa.init(Cipher.ENCRYPT_MODE, privata);
        Files.write(fileFirma, rsa.doFinal(hash));
    }

    public static boolean verificaFirma(Path file, PublicKey pubblica, Path fileFirma)
            throws IOException, GeneralSecurityException {

        byte[] hashAttuale = CryptoUtils.calcolaSHA256(file);
        byte[] firma = Files.readAllBytes(fileFirma);

        Cipher rsa = Cipher.getInstance(RSA_FIRMA);
        rsa.init(Cipher.DECRYPT_MODE, pubblica);

        try {
            // Decifro la firma e ottengo l'hash calcolato al momento della firma
            byte[] hashFirmato = rsa.doFinal(firma);
            // Se i due hash sono uguali, il file non è stato modificato
            return MessageDigest.isEqual(hashAttuale, hashFirmato);
        } catch (BadPaddingException | IllegalBlockSizeException e) {
            // La firma è rovinata o è stata fatta con un'altra chiave
            return false;
        }
    }
}