import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.util.Scanner;

// Menu testuale del programma
public class Main {

    private static final Path CARTELLA = Path.of("file");
    private static final Path ELENCO = Path.of("SHA256_malicious_hashes.txt");
    private static final Path FIRMA = CARTELLA.resolve("firma.sig");

    public static void main(String[] args) {
        KeyPair chiavi;

        // All'avvio preparo la cartella e le chiavi: se fallisce, esco
        try {
            Files.createDirectories(CARTELLA);
            chiavi = CryptoUtils.caricaOGeneraChiavi();
        } catch (IOException | GeneralSecurityException | NumberFormatException e) {
            System.out.println("Errore all'avvio: " + e.getMessage());
            return;
        }

        Scanner tastiera = new Scanner(System.in);

        // Il menu si ripete finché l'utente non sceglie 0
        while (true) {
            System.out.println("\n--- MENU ---");
            System.out.println("1) Cifra file");
            System.out.println("2) Decifra file");
            System.out.println("3) Controllo integrità / malware");
            System.out.println("4) Firma file");
            System.out.println("5) Verifica firma");
            System.out.println("0) Esci");
            System.out.print("Scelta: ");

            // Leggo la scelta come testo, così una lettera non manda in errore
            String scelta = tastiera.nextLine().trim();

            if (scelta.equals("0")) {
                break;
            }
            if (!scelta.matches("[1-5]")) {
                System.out.println("Scelta non valida");
                continue;
            }

            System.out.print("Nome del file (nella cartella 'file'): ");
            String nome = tastiera.nextLine().trim();

            try {
                Path file = CARTELLA.resolve(nome);

                switch (scelta) {
                    case "1":
                        Cryptography.cifraFile(file, chiavi.getPublic());
                        System.out.println("File cifrato: creati " + nome + ".enc e " + nome + ".key");
                        break;
                    case "2":
                        // Qui si scrive il nome originale, senza .enc
                        Path uscita = Cryptography.decifraFile(file, chiavi.getPrivate());
                        System.out.println("File decifrato: " + uscita);
                        break;
                    case "3":
                        boolean infetto = Cryptography.verificaMalware(file, ELENCO);
                        System.out.println(infetto ? "File INFETTO" : "File SICURO");
                        break;
                    case "4":
                        Cryptography.firmaFile(file, chiavi.getPrivate(), FIRMA);
                        System.out.println("Firma salvata in " + FIRMA);
                        break;
                    case "5":
                        boolean autentico = Cryptography.verificaFirma(file, chiavi.getPublic(), FIRMA);
                        System.out.println(autentico ? "Documento AUTENTICO"
                                : "Documento MODIFICATO o firma non valida");
                        break;
                }
            } catch (NoSuchFileException e) {
                System.out.println("File non trovato: " + e.getFile());
            } catch (InvalidPathException e) {
                System.out.println("Nome del file non valido");
            } catch (IOException e) {
                System.out.println("Errore di lettura/scrittura: " + e.getMessage());
            } catch (GeneralSecurityException e) {
                System.out.println("Errore crittografico: " + e.getMessage());
            }
        }
        tastiera.close();
    }
}