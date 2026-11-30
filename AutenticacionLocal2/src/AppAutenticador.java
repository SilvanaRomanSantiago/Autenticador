import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Scanner;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * PROGRAMA 1: AppAutenticador
 * Simula una aplicación autenticadora local (TOTP - RFC 6238) y provee
 * las funciones criptográficas compartidas con SistemaLogin.
 */
public class AppAutenticador {

    public static final String ARCHIVO_SECRETO = "secreto_totp.txt";
    public static final long INTERVALO_SEGUNDOS = 30L;
    public static final int TAMANO_SECRETO_BYTES = 20;
    private static final String ALFABETO_BASE32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        boolean continuar = true;

        mostrarEncabezado();

        while (continuar) {
            System.out.println("\n--- MENÚ DE CONFIGURACIÓN Y GENERACIÓN (APP AUTENTICADOR) ---");
            System.out.println("1. Generar nuevo secreto aleatorio y guardarlo localmente");
            System.out.println("2. Mostrar código TOTP actual (6 dígitos)");
            System.out.println("3. Ver ventana de códigos (anterior, actual y siguiente)");
            System.out.println("4. Salir");
            System.out.print("Selecciona una opción: ");

            String opcion = scanner.nextLine().trim();

            switch (opcion) {
                case "1":
                    opcionGenerarSecreto(scanner);
                    break;
                case "2":
                    opcionMostrarCodigoActual();
                    break;
                case "3":
                    opcionMostrarVentanaCodigos();
                    break;
                case "4":
                    continuar = false;
                    System.out.println("Cerrando AppAutenticador.");
                    break;
                default:
                    System.out.println("[ERROR] Opción no válida. Ingresa un número del 1 al 4.");
            }
        }
        scanner.close();
    }

    private static void mostrarEncabezado() {
        System.out.println("============================================================");
        System.out.println("        PROYECTO 2: AUTENTICACIÓN LOCAL TOTP (PROGRAMA 1)");
        System.out.println("============================================================");
    }

    private static void opcionGenerarSecreto(Scanner scanner) {
        Path ruta = Paths.get(ARCHIVO_SECRETO);
        if (Files.exists(ruta)) {
            System.out.print("Ya existe '" + ARCHIVO_SECRETO + "'. ¿Deseas sobrescribirlo? (s/n): ");
            String respuesta = scanner.nextLine().trim().toLowerCase();
            if (!respuesta.equals("s")) {
                System.out.println("Operación cancelada. Se conserva el secreto actual.");
                return;
            }
        }

        try {
            String secretoBase32 = generarSecretoBase32();
            guardarSecreto(secretoBase32, ARCHIVO_SECRETO);

            System.out.println("\n[OK] Secreto generado y guardado en '" + ARCHIVO_SECRETO + "'.");
            System.out.println("Secreto en Base32 : " + secretoBase32);
            System.out.println("Longitud          : " + secretoBase32.length() + " caracteres (" + (TAMANO_SECRETO_BYTES * 8) + " bits)");
            System.out.println("IMPORTANTE: Mantén este secreto privado y agrégalo a .gitignore.");
        } catch (IOException e) {
            System.out.println("[ERROR] No se pudo guardar el secreto en disco: " + e.getMessage());
        }
    }

    private static void opcionMostrarCodigoActual() {
        try {
            String secretoBase32 = cargarSecreto(ARCHIVO_SECRETO);
            byte[] claveSecreta = decodificarBase32(secretoBase32);
            long contadorActual = obtenerContadorTiempoActual();
            long segundosRestantes = obtenerSegundosRestantes();

            String codigo = generarCodigoTOTP(claveSecreta, contadorActual);

            System.out.println("\n+-------------------------------------------+");
            System.out.println("|  CÓDIGO TOTP ACTUAL :  " + codigo + "             |");
            System.out.println("|  Válido por aprox.  :  " + String.format("%2d", segundosRestantes) + " segundos        |");
            System.out.println("|  Contador de tiempo :  " + contadorActual + "          |");
            System.out.println("+-------------------------------------------+");
            System.out.println("Nota: El código cambia automáticamente cada " + INTERVALO_SEGUNDOS + " segundos.");
        } catch (IOException e) {
            System.out.println("[ERROR] " + e.getMessage());
            System.out.println("Sugerencia: Usa primero la opción 1 para generar un secreto.");
        } catch (IllegalArgumentException e) {
            System.out.println("[ERROR] El archivo secreto tiene un formato Base32 inválido: " + e.getMessage());
        } catch (GeneralSecurityException e) {
            System.out.println("[ERROR] Error criptográfico al calcular HMAC-SHA1: " + e.getMessage());
        }
    }

    private static void opcionMostrarVentanaCodigos() {
        try {
            String secretoBase32 = cargarSecreto(ARCHIVO_SECRETO);
            byte[] claveSecreta = decodificarBase32(secretoBase32);
            long contadorActual = obtenerContadorTiempoActual();
            long segundosRestantes = obtenerSegundosRestantes();

            String codigoAnterior = generarCodigoTOTP(claveSecreta, contadorActual - 1);
            String codigoActual = generarCodigoTOTP(claveSecreta, contadorActual);
            String codigoSiguiente = generarCodigoTOTP(claveSecreta, contadorActual + 1);

            System.out.println("\n--- VENTANA DE TIEMPO (±1 intervalo de 30 s) ---");
            System.out.println("Anterior  (T - 1 = " + (contadorActual - 1) + "): " + codigoAnterior + "  [Aceptado por margen]");
            System.out.println("Actual    (T     = " + contadorActual + "): " + codigoActual + "  [Vigente: " + segundosRestantes + " s restantes]");
            System.out.println("Siguiente (T + 1 = " + (contadorActual + 1) + "): " + codigoSiguiente + "  [Aceptado por margen]");
        } catch (Exception e) {
            System.out.println("[ERROR] No se pudo calcular la ventana de códigos: " + e.getMessage());
        }
    }

    // =========================================================================
    // NÚCLEO CRIPTOGRÁFICO TOTP (Compartido con Programa 2: SistemaLogin)
    // =========================================================================

    public static String generarSecretoBase32() {
        SecureRandom random = new SecureRandom();
        byte[] bytesAleatorios = new byte[TAMANO_SECRETO_BYTES];
        random.nextBytes(bytesAleatorios);
        return codificarBase32(bytesAleatorios);
    }

    /**
     * Convierte un arreglo de bytes a texto Base32 (RFC 4648, sin relleno '=').
     */
    public static String codificarBase32(byte[] datos) {
        StringBuilder resultado = new StringBuilder();
        int buffer = 0;
        int bitsEnBuffer = 0;

        for (int i = 0; i < datos.length; i++) {
            buffer = (buffer << 8) | (datos[i] & 0xFF);
            bitsEnBuffer += 8;

            while (bitsEnBuffer >= 5) {
                int indice = (buffer >> (bitsEnBuffer - 5)) & 0x1F;
                resultado.append(ALFABETO_BASE32.charAt(indice));
                bitsEnBuffer -= 5;
            }
        }

        if (bitsEnBuffer > 0) {
            int indice = (buffer << (5 - bitsEnBuffer)) & 0x1F;
            resultado.append(ALFABETO_BASE32.charAt(indice));
        }

        return resultado.toString();
    }

    /**
     * Convierte una cadena Base32 a su arreglo original de bytes.
     */
    public static byte[] decodificarBase32(String textoBase32) {
        if (textoBase32 == null) {
            throw new IllegalArgumentException("El secreto es nulo.");
        }

        String limpio = textoBase32.trim().replace("=", "").replace(" ", "").toUpperCase();
        if (limpio.isEmpty()) {
            throw new IllegalArgumentException("El secreto está vacío.");
        }

        int longitudBytes = (limpio.length() * 5) / 8;
        byte[] resultado = new byte[longitudBytes];
        int buffer = 0;
        int bitsEnBuffer = 0;
        int posicion = 0;

        for (int i = 0; i < limpio.length(); i++) {
            char c = limpio.charAt(i);
            int valor = ALFABETO_BASE32.indexOf(c);
            if (valor == -1) {
                throw new IllegalArgumentException("Carácter fuera del alfabeto Base32: '" + c + "'");
            }

            buffer = (buffer << 5) | valor;
            bitsEnBuffer += 5;

            if (bitsEnBuffer >= 8) {
                resultado[posicion++] = (byte) ((buffer >> (bitsEnBuffer - 8)) & 0xFF);
                bitsEnBuffer -= 8;
            }
        }

        return resultado;
    }

    public static void guardarSecreto(String secretoBase32, String rutaArchivo) throws IOException {
        Path ruta = Paths.get(rutaArchivo);
        Files.write(ruta, secretoBase32.getBytes(StandardCharsets.UTF_8));
    }

    /**
     * Carga el secreto desde un archivo local.
     */
    public static String cargarSecreto(String rutaArchivo) throws IOException {
        Path ruta = Paths.get(rutaArchivo);
        if (!Files.exists(ruta)) {
            throw new IOException("No se encontró el archivo de secreto '" + rutaArchivo + "'.");
        }
        byte[] contenido = Files.readAllBytes(ruta);
        return new String(contenido, StandardCharsets.UTF_8).trim();
    }

    /**
     * Calcula el contador de tiempo actual: floor(UnixTimeSegundos / 30).
     */
    public static long obtenerContadorTiempoActual() {
        long segundosUnix = System.currentTimeMillis() / 1000L;
        return segundosUnix / INTERVALO_SEGUNDOS;
    }

    /**
     * Calcula cuántos segundos faltan para que cambie el código actual.
     */
    public static long obtenerSegundosRestantes() {
        long segundosUnix = System.currentTimeMillis() / 1000L;
        return INTERVALO_SEGUNDOS - (segundosUnix % INTERVALO_SEGUNDOS);
    }

    /**
     * Genera un código TOTP de 6 dígitos usando HMAC-SHA1 y truncamiento dinámico (RFC 4226 / RFC 6238).
     */
    public static String generarCodigoTOTP(byte[] claveSecreta, long contadorTiempo)
            throws GeneralSecurityException {

        // 1. Convertir el contador (long de 64 bits) en 8 bytes Big-Endian
        byte[] bytesContador = ByteBuffer.allocate(8).putLong(contadorTiempo).array();

        // 2. Calcular HMAC-SHA1(claveSecreta, bytesContador)
        Mac mac = Mac.getInstance("HmacSHA1");
        SecretKeySpec llave = new SecretKeySpec(claveSecreta, "HmacSHA1");
        mac.init(llave);
        byte[] hash = mac.doFinal(bytesContador); // Resultado de 20 bytes

        // 3. Truncamiento dinámico: los últimos 4 bits del último byte definen el offset (0..15)
        int offset = hash[hash.length - 1] & 0x0F;

        // 4. Tomar 4 bytes desde offset y eliminar el bit de signo (& 0x7F) -> entero de 31 bits
        int codigoBinario = ((hash[offset] & 0x7F) << 24)
                | ((hash[offset + 1] & 0xFF) << 16)
                | ((hash[offset + 2] & 0xFF) << 8)
                | (hash[offset + 3] & 0xFF);

        // 5. Reducir a 6 dígitos con módulo 1,000,000 y rellenar con ceros a la izquierda
        int otp = codigoBinario % 1000000;
        return String.format("%06d", otp);
    }

    /**
     * Verifica si un código de 6 dígitos coincide dentro de la ventana [-ventana, +ventana].
     * Usa comparación en tiempo constante (MessageDigest.isEqual).
     */
    public static boolean verificarCodigoTOTP(byte[] claveSecreta, String codigoIngresado,
                                            long contadorActual, int ventana)
            throws GeneralSecurityException {

        if (codigoIngresado == null || !codigoIngresado.matches("\\d{6}")) {
            return false;
        }

        byte[] bytesIngresados = codigoIngresado.getBytes(StandardCharsets.UTF_8);
        boolean valido = false;

        for (int desplazamiento = -ventana; desplazamiento <= ventana; desplazamiento++) {
            String codigoEsperado = generarCodigoTOTP(claveSecreta, contadorActual + desplazamiento);
            byte[] bytesEsperados = codigoEsperado.getBytes(StandardCharsets.UTF_8);

            if (MessageDigest.isEqual(bytesEsperados, bytesIngresados)) {
                valido = true;
            }
        }

        return valido;
    }
}