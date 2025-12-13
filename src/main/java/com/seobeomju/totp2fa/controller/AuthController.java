package com.seobeomju.totp2fa.controller;

import com.seobeomju.totp2fa.domain.User;
import com.seobeomju.totp2fa.dto.SignupRequest;
import com.seobeomju.totp2fa.repository.UserRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;

@Controller
public class AuthController {

    private final UserRepository userRepository;
    private final PasswordEncoder passwordEncoder;

    public AuthController(UserRepository userRepository,
                          PasswordEncoder passwordEncoder) {
        this.userRepository = userRepository;
        this.passwordEncoder = passwordEncoder;
    }

    @GetMapping("/signup")
    public String signupForm(Model model) {
        model.addAttribute("signupRequest", new SignupRequest());
        return "signup";
    }

    @PostMapping("/signup")
    public String signup(@ModelAttribute SignupRequest request) {
        String hash = passwordEncoder.encode(request.getPassword());

        User user = new User(
                request.getUsername(),
                request.getEmail(),
                hash
        );

        userRepository.save(user);
        return "redirect:/home";
    }

    @GetMapping("/home")
    public String home() {
        return "home";
    }

    // 로그인 폼
    @GetMapping("/login")
    public String login() {
        return "login"; // templates/login.html 을 보여달라는 의미
    }
}
