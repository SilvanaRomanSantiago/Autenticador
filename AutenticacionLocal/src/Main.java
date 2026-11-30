import java.util.Scanner;

public class Main {
    // Contraseña de demostración solicitada en los requisitos
    private static final String PASSWORD_DEMO = "admin123";

    public static void main(String[] args) {
        Scanner scanner = new Scanner(System.in);
        boolean salir = false;

        while (!salir) {
            System.out.println("\n=== SIMULADOR DE AUTENTICACIÓN TOTP ===");
            System.out.println("1. Configurar cuenta (Generar secreto)");
            System.out.println("2. Iniciar sesión (Contraseña + TOTP)");
            System.out.println("3. Ejecutar batería de pruebas técnicas");
            System.out.println("4. Salir");
            System.out.print("Seleccione una opción: ");
            
            String opcion = scanner.nextLine();

            switch (opcion) {
                case "1":
                    String secreto = GeneradorSecreto.generarYGuardarSecreto();
                    System.out.println("¡Configuración exitosa!");
                    System.out.println("Tu secreto Base32 es: " + secreto);
                    System.out.println("(En un sistema real, esto se mostraría como un Código QR)");
                    break;

                case "2":
                    System.out.print("Ingrese su contraseña: ");
                    String password = scanner.nextLine();
                    
                    if (!password.equals(PASSWORD_DEMO)) {
                        System.out.println("[ERROR] Contraseña incorrecta.");
                        break;
                    }

                    String secretoGuardado = GeneradorSecreto.cargarSecreto();
                    if (secretoGuardado == null) {
                        System.out.println("[ERROR] No hay secreto configurado. Vaya a la opción 1 primero.");
                        break;
                    }

                    System.out.print("Ingrese el código TOTP de 6 dígitos: ");
                    String codigoTotp = scanner.nextLine();

                    try {
                        if (GeneradorTOTP.verificarCodigo(secretoGuardado, codigoTotp)) {
                            System.out.println("\n[ ACCESO CONCEDIDO ] - ¡Bienvenido!");
                        } else {
                            System.out.println("\n[ ACCESO DENEGADO ] - Código incorrecto o expirado.");
                        }
                    } catch (Exception e) {
                        System.out.println("Error procesando el código: " + e.getMessage());
                    }
                    break;

                case "3":
                    PruebasTOTP.ejecutarPruebas();
                    break;

                case "4":
                    salir = true;
                    System.out.println("Saliendo del simulador...");
                    break;

                default:
                    System.out.println("Opción no válida.");
            }
        }
        scanner.close();
    }
}