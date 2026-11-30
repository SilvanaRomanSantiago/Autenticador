import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.MessageDigest;

public class GeneradorTOTP {

    // Método principal: Calcula el código de 6 dígitos
    public static String generarCodigo(String secretoBase32, long tiempoActualMillis) throws Exception {
        // 1. Calcular el "bloque de tiempo" (1 bloque = 30 segundos)
        long bloqueTiempo = tiempoActualMillis / 30000;

        // 2. Convertir el bloque de tiempo a un arreglo de 8 bytes
        byte[] tiempoBytes = ByteBuffer.allocate(8).putLong(bloqueTiempo).array();

        // 3. Decodificar el secreto de Base32 a bytes
        byte[] secretoBytes = UtilidadBase32.decodificar(secretoBase32);

        // 4. Inicializar HMAC-SHA1
        Mac mac = Mac.getInstance("HmacSHA1");
        mac.init(new SecretKeySpec(secretoBytes, "RAW"));
        
        // 5. Generar el Hash
        byte[] hash = mac.doFinal(tiempoBytes);

        // 6. Truncamiento dinámico (Extraer 6 dígitos del hash)
        int offset = hash[hash.length - 1] & 0xf;
        int numeroExtraido = ((hash[offset] & 0x7f) << 24) |
                            ((hash[offset + 1] & 0xff) << 16) |
                            ((hash[offset + 2] & 0xff) << 8) |
                            (hash[offset + 3] & 0xff);

        int codigo6Digitos = numeroExtraido % 1000000;
        
        // Formatear para que siempre tenga 6 dígitos (ej. 001234)
        return String.format("%06d", codigo6Digitos);
    }

    // Verifica aceptando una "ventana" de tiempo (el bloque actual y el anterior)
    public static boolean verificarCodigo(String secretoBase32, String codigoUsuario) throws Exception {
        long tiempoActual = System.currentTimeMillis();
        
        // Verificamos el código de los 30 segundos actuales
        String codigoActual = generarCodigo(secretoBase32, tiempoActual);
        if (MessageDigest.isEqual(codigoActual.getBytes(), codigoUsuario.getBytes())) {
            return true; // Correcto
        }

        // Verificamos el código de los 30 segundos anteriores (ventana de tolerancia)
        String codigoAnterior = generarCodigo(secretoBase32, tiempoActual - 30000);
        if (MessageDigest.isEqual(codigoAnterior.getBytes(), codigoUsuario.getBytes())) {
            return true; // Correcto (el usuario tardó en escribirlo pero es válido)
        }

        return false; // Incorrecto o vencido
    }
}