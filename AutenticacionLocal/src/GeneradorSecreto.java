import java.security.SecureRandom;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.io.IOException;

public class GeneradorSecreto {
    private static final String RUTA_ARCHIVO = "secreto_local.key";

    public static String generarYGuardarSecreto() {
        // 1. Generar 10 bytes aleatorios usando criptografía segura
        SecureRandom random = new SecureRandom();
        byte[] bytesSecretos = new byte[10];
        random.nextBytes(bytesSecretos);

        // 2. Convertir a Base32
        String secretoBase32 = UtilidadBase32.codificar(bytesSecretos);

        // 3. Guardar en un archivo local
        try {
            Files.write(Paths.get(RUTA_ARCHIVO), secretoBase32.getBytes());
            System.out.println("[ÉXITO] Secreto generado y guardado en: " + RUTA_ARCHIVO);
        } catch (IOException e) {
            System.out.println("[ERROR] No se pudo guardar el secreto: " + e.getMessage());
        }

        return secretoBase32;
    }

    public static String cargarSecreto() {
        try {
            return new String(Files.readAllBytes(Paths.get(RUTA_ARCHIVO)));
        } catch (IOException e) {
            return null;
        }
    }
}