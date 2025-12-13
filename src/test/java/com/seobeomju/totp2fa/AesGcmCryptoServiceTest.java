package com.seobeomju.totp2fa;

import com.seobeomju.totp2fa.service.AesGcmCryptoService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest
class AesGcmCryptoServiceTest {

    @Autowired
    AesGcmCryptoService aes;

    @Test
    void encryptDecrypt() {
        String plain = "TEST-SECRET-123456";

        String enc = aes.encryptToBase64(plain);
        String dec = aes.decryptFromBase64(enc);

        System.out.println("ENC = " + enc);
        System.out.println("DEC = " + dec);

        assertThat(dec).isEqualTo(plain);
    }
}
