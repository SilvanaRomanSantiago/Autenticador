import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Scanner;

/**
 * PROGRAMA 2: SistemaLogin
 * Simula un servicio protegido por autenticación de dos factores (2FA):
 *   Factor 1: Usuario y contraseña de demostración.
 *   Factor 2: Código temporal TOTP de 6 dígitos con ventana de tolerancia (±1 intervalo).
 * También incluye la suite automatizada de pruebas obligatorias.
 */
public class SistemaLogin {

    // Credenciales ficticias únicamente para la demostración local
    private static final String USUARIO_DEMO = "estudiante";
    private static final String CONTRASENA_DEMO = "Demo2FA#2026";

    // Ventana de tolerancia: 1 significa aceptar T-1, T y T+1 (±30 segundos)
    private static final int VENTANA_ACEPTACION = 1;

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        boolean continuar = true;

        mostrarEncabezado();

        while (continuar) {
            System.out.println("\n--- MENÚ DE VERIFICACIÓN Y PRUEBAS (SISTEMA LOGIN) ---");
            System.out.println("1. Iniciar sesión con 2FA (Contraseña + Código TOTP)");
            System.out.println("2. Ejecutar pruebas obligatorias automatizadas");
            System.out.println("3. Verificar estado del secreto local");
            System.out.println("4. Salir");
            System.out.print("Selecciona una opción: ");

            String opcion = scanner.nextLine().trim();

            switch (opcion) {
                case "1":
                    opcionIniciarSesion(scanner);
                    break;
                case "2":
                    ejecutarPruebasObligatorias();
                    break;
                case "3":
                    verificarEstadoSecreto();
                    break;
                case "4":
                    continuar = false;
                    System.out.println("Cerrando SistemaLogin.");
                    break;
                default:
                    System.out.println("[ERROR] Opción no válida. Ingresa un número del 1 al 4.");
            }
        }
        scanner.close();
    }

    private static void mostrarEncabezado() {
        System.out.println("============================================================");
        System.out.println("      PROYECTO 2: VERIFICADOR DE ACCESO 2FA (PROGRAMA 2)");
        System.out.println("============================================================");
        System.out.println("Credenciales de prueba -> Usuario: " + USUARIO_DEMO
                + " | Contraseña: " + CONTRASENA_DEMO);
    }

    private static void opcionIniciarSesion(Scanner scanner) {
        System.out.println("\n=== INICIO DE SESIÓN (2 FACTORES) ===");

        // Verificar primero que el secreto exista y sea válido
        byte[] claveSecreta;
        try {
            String secretoBase32 = AppAutenticador.cargarSecreto(AppAutenticador.ARCHIVO_SECRETO);
            claveSecreta = AppAutenticador.decodificarBase32(secretoBase32);
        } catch (IOException e) {
            System.out.println("[ERROR] No se puede iniciar sesión: " + e.getMessage());
            System.out.println("Ejecuta primero AppAutenticador (opción 1) para generar el secreto.");
            return;
        } catch (IllegalArgumentException e) {
            System.out.println("[ERROR] El archivo de secreto está dañado o alterado: " + e.getMessage());
            return;
        }

        // PASO 1: Verificación de contraseña de demostración
        System.out.print("Usuario: ");
        String usuario = scanner.nextLine().trim();

        System.out.print("Contraseña de demostración: ");
        String contrasena = scanner.nextLine();

        boolean usuarioValido = compararEnTiempoConstante(USUARIO_DEMO, usuario);
        boolean contrasenaValida = compararEnTiempoConstante(CONTRASENA_DEMO, contrasena);

        if (!usuarioValido || !contrasenaValida) {
            System.out.println("[ACCESO DENEGADO] Usuario o contraseña de demostración incorrectos.");
            return;
        }

        System.out.println("[OK] Factor 1 verificado (contraseña correcta).");

        // PASO 2: Verificación del código temporal TOTP
        System.out.print("Ingresa el código TOTP de 6 dígitos (desde AppAutenticador): ");
        String codigoIngresado = scanner.nextLine().trim();

        if (!codigoIngresado.matches("\\d{6}")) {
            System.out.println("[ACCESO DENEGADO] Formato inválido. El código debe tener exactamente 6 dígitos numéricos.");
            return;
        }

        try {
            long contadorActual = AppAutenticador.obtenerContadorTiempoActual();
            boolean codigoValido = AppAutenticador.verificarCodigoTOTP(
                    claveSecreta, codigoIngresado, contadorActual, VENTANA_ACEPTACION);

            if (codigoValido) {
                System.out.println("\n************************************************************");
                System.out.println("  [ACCESO CONCEDIDO] Autenticación de dos pasos exitosa.");
                System.out.println("  Bienvenido, " + usuario + ".");
                System.out.println("************************************************************");
            } else {
                System.out.println("\n[ACCESO DENEGADO] Código TOTP inválido o vencido.");
                System.out.println("Posibles causas:");
                System.out.println(" - Escribiste mal algún dígito.");
                System.out.println(" - El código expiró fuera de la ventana permitida (±30 s).");
                System.out.println(" - El reloj del sistema está desfasado.");
            }
        } catch (GeneralSecurityException e) {
            System.out.println("[ERROR] Fallo criptográfico durante la verificación: " + e.getMessage());
        }
    }

    /**
     * Ejecuta todas las pruebas obligatorias del proyecto usando un secreto en memoria
     * (no modifica ni sobrescribe el archivo secreto_totp.txt del usuario).
     */
    private static void ejecutarPruebasObligatorias() {
        System.out.println("\n============================================================");
        System.out.println("        EJECUCIÓN DE PRUEBAS OBLIGATORIAS (TOTP)");
        System.out.println("============================================================");

        int aprobadas = 0;
        int totalPruebas = 6;

        try {
            // PRUEBA 1: Generar secreto aleatorio
            String secretoPrueba = AppAutenticador.generarSecretoBase32();
            byte[] clavePrueba = AppAutenticador.decodificarBase32(secretoPrueba);
            boolean prueba1 = (secretoPrueba.length() == 32 && clavePrueba.length == AppAutenticador.TAMANO_SECRETO_BYTES);
            System.out.println("Prueba 1 - Generar secreto aleatorio Base32 : " + resultadoTexto(prueba1));
            System.out.println("           Secreto temporal (solo memoria)  : " + secretoPrueba);
            if (prueba1) aprobadas++;

            // PRUEBA 2: Calcular un código de 6 dígitos
            long contadorActual = AppAutenticador.obtenerContadorTiempoActual();
            String codigoActual = AppAutenticador.generarCodigoTOTP(clavePrueba, contadorActual);
            boolean prueba2 = codigoActual.matches("\\d{6}");
            System.out.println("Prueba 2 - Calcular código de 6 dígitos     : " + resultadoTexto(prueba2));
            System.out.println("           Código calculado para T=" + contadorActual + " : " + codigoActual);
            if (prueba2) aprobadas++;

            // PRUEBA 3: Aceptar un código correcto (actual y dentro de ventana T-1)
            boolean aceptaActual = AppAutenticador.verificarCodigoTOTP(
                    clavePrueba, codigoActual, contadorActual, VENTANA_ACEPTACION);
            String codigoVentanaAnterior = AppAutenticador.generarCodigoTOTP(clavePrueba, contadorActual - 1);
            boolean aceptaVentana = AppAutenticador.verificarCodigoTOTP(
                    clavePrueba, codigoVentanaAnterior, contadorActual, VENTANA_ACEPTACION);
            boolean prueba3 = aceptaActual && aceptaVentana;
            System.out.println("Prueba 3 - Aceptar código correcto y ventana: " + resultadoTexto(prueba3));
            System.out.println("           T (actual): " + aceptaActual + " | T-1 (margen -30s): " + aceptaVentana);
            if (prueba3) aprobadas++;

            // PRUEBA 4: Rechazar un código incorrecto
            String codigoIncorrecto = "000000";
            while (AppAutenticador.verificarCodigoTOTP(clavePrueba, codigoIncorrecto, contadorActual, VENTANA_ACEPTACION)) {
                int siguiente = (Integer.parseInt(codigoIncorrecto) + 1) % 1000000;
                codigoIncorrecto = String.format("%06d", siguiente);
            }
            boolean rechazaIncorrecto = !AppAutenticador.verificarCodigoTOTP(
                    clavePrueba, codigoIncorrecto, contadorActual, VENTANA_ACEPTACION);
            System.out.println("Prueba 4 - Rechazar código incorrecto       : " + resultadoTexto(rechazaIncorrecto));
            System.out.println("           Código probado: " + codigoIncorrecto + " -> Rechazado correctamente");
            if (rechazaIncorrecto) aprobadas++;

            // PRUEBA 5: Rechazar código vencido fuera de la ventana (hace 90 segundos: T - 3)
            String codigoVencido = AppAutenticador.generarCodigoTOTP(clavePrueba, contadorActual - 3);
            boolean rechazaVencido = !AppAutenticador.verificarCodigoTOTP(
                    clavePrueba, codigoVencido, contadorActual, VENTANA_ACEPTACION);
            System.out.println("Prueba 5 - Rechazar código vencido (T - 3)  : " + resultadoTexto(rechazaVencido));
            System.out.println("           Código de hace ~90 s (" + codigoVencido + ") -> Fuera de ventana ±30 s");
            if (rechazaVencido) aprobadas++;

            // PRUEBA 6: Simular reloj desfasado (+5 minutos = +10 intervalos de 30 s)
            long contadorRelojMal = contadorActual + 10;
            String codigoRelojMal = AppAutenticador.generarCodigoTOTP(clavePrueba, contadorRelojMal);
            boolean rechazaDesfasado = !AppAutenticador.verificarCodigoTOTP(
                    clavePrueba, codigoRelojMal, contadorActual, VENTANA_ACEPTACION);
            System.out.println("Prueba 6 - Simular reloj desfasado (+5 min) : " + resultadoTexto(rechazaDesfasado));
            System.out.println("           Código con reloj +5 min (" + codigoRelojMal + ") -> Rechazado por desfase");
            if (rechazaDesfasado) aprobadas++;

            System.out.println("------------------------------------------------------------");
            System.out.println("Resultado final: " + aprobadas + " / " + totalPruebas + " pruebas exitosas.");
        } catch (GeneralSecurityException e) {
            System.out.println("[ERROR] Error inesperado durante las pruebas: " + e.getMessage());
        }
    }

    private static void verificarEstadoSecreto() {
        try {
            String secretoBase32 = AppAutenticador.cargarSecreto(AppAutenticador.ARCHIVO_SECRETO);
            byte[] bytes = AppAutenticador.decodificarBase32(secretoBase32);
            String enmascarado = secretoBase32.length() > 8
                    ? secretoBase32.substring(0, 4) + "************************" + secretoBase32.substring(secretoBase32.length() - 4)
                    : "****";

            System.out.println("\n[OK] Archivo '" + AppAutenticador.ARCHIVO_SECRETO + "' encontrado y válido.");
            System.out.println("Vista parcial (oculta): " + enmascarado);
            System.out.println("Tamaño decodificado   : " + bytes.length + " bytes (" + (bytes.length * 8) + " bits)");
        } catch (IOException e) {
            System.out.println("\n[AVISO] " + e.getMessage());
            System.out.println("Ejecuta AppAutenticador (opción 1) para crearlo.");
        } catch (IllegalArgumentException e) {
            System.out.println("\n[ERROR] El archivo existe pero no es un Base32 válido: " + e.getMessage());
        }
    }

    private static boolean compararEnTiempoConstante(String esperado, String ingresado) {
        if (esperado == null || ingresado == null) {
            return false;
        }
        byte[] a = esperado.getBytes(StandardCharsets.UTF_8);
        byte[] b = ingresado.getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(a, b);
    }

    private static String resultadoTexto(boolean exito) {
        return exito ? "[PASÓ]" : "[FALLÓ]";
    }
}