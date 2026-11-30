public class UtilidadBase32 {
    private static final String ALFABETO = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    // Convierte un arreglo de bytes (el secreto original) a texto Base32
    public static String codificar(byte[] datos) {
        StringBuilder resultado = new StringBuilder();
        int buffer = 0;
        int bitsLeft = 0;
        for (byte b : datos) {
            buffer <<= 8;
            buffer |= (b & 0xFF);
            bitsLeft += 8;
            while (bitsLeft >= 5) {
                bitsLeft -= 5;
                resultado.append(ALFABETO.charAt((buffer >> bitsLeft) & 31));
            }
        }
        if (bitsLeft > 0) {
            buffer <<= (5 - bitsLeft);
            resultado.append(ALFABETO.charAt(buffer & 31));
        }
        return resultado.toString();
    }

    // Convierte el texto Base32 de vuelta a bytes para poder hacer la criptografía
    public static byte[] decodificar(String base32) {
        base32 = base32.toUpperCase().replaceAll("[=]", "");
        byte[] resultado = new byte[base32.length() * 5 / 8];
        int buffer = 0;
        int bitsLeft = 0;
        int index = 0;
        for (char c : base32.toCharArray()) {
            buffer <<= 5;
            buffer |= ALFABETO.indexOf(c) & 31;
            bitsLeft += 5;
            if (bitsLeft >= 8) {
                bitsLeft -= 8;
                resultado[index++] = (byte) (buffer >> bitsLeft);
            }
        }
        return resultado;
    }
}