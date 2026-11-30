public class PruebasTOTP {
    
    public static void ejecutarPruebas() {
        System.out.println("\n--- INICIANDO BATERÍA DE PRUEBAS ---");
        try {
            // 1. Generar secreto
            String secreto = GeneradorSecreto.generarYGuardarSecreto();
            long tiempoActual = System.currentTimeMillis();

            // 2. Calcular código correcto
            String codigoCorrecto = GeneradorTOTP.generarCodigo(secreto, tiempoActual);
            System.out.println("Código generado para AHORA: " + codigoCorrecto);

            // 3. Aceptar código correcto
            boolean prueba1 = GeneradorTOTP.verificarCodigo(secreto, codigoCorrecto);
            System.out.println("Prueba 1 (Código correcto): " + (prueba1 ? "PASÓ" : "FALLÓ"));

            // 4. Rechazar incorrecto
            boolean prueba2 = !GeneradorTOTP.verificarCodigo(secreto, "000000");
            System.out.println("Prueba 2 (Rechazar incorrecto): " + (prueba2 ? "PASÓ" : "FALLÓ"));

            // 5. Rechazar vencido (simulamos un código generado hace 2 minutos)
            String codigoVencido = GeneradorTOTP.generarCodigo(secreto, tiempoActual - 120000);
            boolean prueba3 = !GeneradorTOTP.verificarCodigo(secreto, codigoVencido);
            System.out.println("Prueba 3 (Rechazar vencido fuera de ventana): " + (prueba3 ? "PASÓ" : "FALLÓ"));

            // 6. Explicación del Reloj
            System.out.println("\n¿Qué pasa si el reloj de la computadora está mal?");
            System.out.println("R: TOTP requiere que el servidor y el cliente compartan la misma hora UTC.");
            System.out.println("Si el reloj está adelantado o atrasado más de 30 segundos, los bloques de tiempo");
            System.out.println("no coincidirán, los códigos generados serán totalmente diferentes y el usuario");
            System.out.println("quedará bloqueado hasta que sincronice su reloj de internet (NTP).");

        } catch (Exception e) {
            System.out.println("Error en las pruebas: " + e.getMessage());
        }
        System.out.println("--- FIN DE LAS PRUEBAS ---\n");
    }
}