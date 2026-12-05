package com.example.authexample.web;

import java.util.List;

import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import com.example.authexample.auth.AppUser;

@Controller
public class HomeController {

    /** Public page: visible to everyone, shows different content once signed in. */
    @GetMapping("/")
    public String home(AppUser user, Model model) {
        if (user != null) {
            model.addAttribute("name", user.displayName());
            model.addAttribute("picture", user.picture());
        }
        return "index";
    }

    /** Protected page: Spring Security redirects to Auth0 if the user is not signed in. */
    @GetMapping("/profile")
    public String profile(AppUser user, Authentication authentication, Model model) {
        model.addAttribute("name", user.displayName());
        model.addAttribute("email", user.email());
        model.addAttribute("picture", user.picture());
        model.addAttribute("claims", user.attributes());
        model.addAttribute("roles", roles(authentication));
        return "profile";
    }

    /** The ROLE_* authorities granted from the Auth0 roles claim, without the prefix. */
    private static List<String> roles(Authentication authentication) {
        return authentication.getAuthorities().stream()
            .map(GrantedAuthority::getAuthority)
            .filter(a -> a.startsWith("ROLE_"))
            .map(a -> a.substring("ROLE_".length()))
            .sorted()
            .toList();
    }
}
