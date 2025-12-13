package com.seobeomju.totp2fa.controller;

import com.seobeomju.totp2fa.domain.User;
import com.seobeomju.totp2fa.repository.UserRepository;
import com.seobeomju.totp2fa.security.CustomUserDetails;
import com.seobeomju.totp2fa.service.TotpService;
import org.springframework.security.core.Authentication;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

import java.util.Base64;

@Controller
public class TwoFactorController {

    private final UserRepository userRepository;
    private final TotpService totpService;

    public TwoFactorController(UserRepository userRepository,
                               TotpService totpService) {
        this.userRepository = userRepository;
        this.totpService = totpService;
    }

    // 2FA 등록 화면
    @GetMapping("/2fa/enroll")
    public String showEnrollPage(Authentication authentication, Model model) {

        CustomUserDetails principal = (CustomUserDetails) authentication.getPrincipal();

        User user = userRepository.findByUsername(principal.getUsername())
                .orElseThrow(() -> new IllegalStateException("로그인 유저를 찾을 수 없습니다."));

        model.addAttribute("twoFactorEnabled", user.isTwoFactorEnabled());

        // DB에 암호화되어 있는 시크릿을 복호화해서 화면에 보여줄 평문(Base32)로 꺼냄
        String plainSecret = totpService.decryptUserSecret(user);
        model.addAttribute("secret", plainSecret);

        // 평문 시크릿이 있으면 otpauth:// URL + QR 코드 생성
        if (plainSecret != null) {
            String otpAuthUrl = totpService.createOtpAuthUrl(user.getUsername(), plainSecret);
            byte[] qrBytes = totpService.generateQrCodeImage(otpAuthUrl);

            String qrDataUri = "data:image/png;base64," +
                    Base64.getEncoder().encodeToString(qrBytes);

            model.addAttribute("qrDataUri", qrDataUri);
        }

        return "2fa-enroll";
    }

    // 새 TOTP 시크릿 발급 (버튼 클릭 시)
    @PostMapping("/2fa/enroll")
    public String enrollSecret(Authentication authentication) {

        CustomUserDetails principal = (CustomUserDetails) authentication.getPrincipal();

        User user = userRepository.findByUsername(principal.getUsername())
                .orElseThrow(() -> new IllegalStateException("로그인 유저를 찾을 수 없습니다."));

        // 내부에서 평문 시크릿 생성 → AES-GCM 암호화 → DB 저장
        totpService.enrollUserSecret(user);

        // 다시 GET /2fa/enroll 로 리다이렉트해서, 새 시크릿 + QR 을 보여준다.
        return "redirect:/2fa/enroll";
    }

    // 2FA 코드 입력 화면
    @GetMapping("/2fa/verify")
    public String showVerifyPage(Authentication authentication, Model model) {

        CustomUserDetails principal = (CustomUserDetails) authentication.getPrincipal();

        User user = userRepository.findByUsername(principal.getUsername())
                .orElseThrow(() -> new IllegalStateException("로그인 유저를 찾을 수 없습니다."));

        model.addAttribute("error", null);

        // 디버그용: 복호화된 평문 시크릿 기반 서버 코드 미리 계산
        String plainSecret = totpService.decryptUserSecret(user);
        if (plainSecret != null) {
            int debugCode = totpService.generateCurrentCodeForDebug(plainSecret);
            model.addAttribute("debugCode", debugCode);
        }

        return "2fa-verify";
    }

    // 2FA 코드 검증 처리
    @PostMapping("/2fa/verify")
    public String verifyCode(@RequestParam("code") String codeStr,
                             Authentication authentication,
                             Model model) {

        CustomUserDetails principal = (CustomUserDetails) authentication.getPrincipal();

        User user = userRepository.findByUsername(principal.getUsername())
                .orElseThrow(() -> new IllegalStateException("로그인 유저를 찾을 수 없습니다."));

        if (user.getTotpSecret() == null || user.getTotpSecret().isBlank()) {
            model.addAttribute("error", "먼저 2FA 시크릿을 발급(Enroll)해 주세요.");
            return "2fa-verify";
        }

        int code;
        try {
            code = Integer.parseInt(codeStr);
        } catch (NumberFormatException e) {
            model.addAttribute("error", "숫자 6자리 코드만 입력해 주세요.");
            return "2fa-verify";
        }

        // 🔐 이제는 단순 문자열이 아니라, user에 저장된 암호문 기반으로 검증
        boolean ok = totpService.verifyUserCode(user, code);

        if (!ok) {
            model.addAttribute("error", "코드가 맞지 않거나 시간이 만료되었습니다. 다시 시도해 주세요.");
            return "2fa-verify";
        }

        // 성공: 계정에 2FA 활성화 플래그 저장
        user.setTwoFactorEnabled(true);
        userRepository.save(user);

        // 나중에 세션 상태(FULLY_AUTHENTICATED) 연동 포인트
        return "redirect:/home";
    }
}
