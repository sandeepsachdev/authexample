package com.example.authexample.web;

import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;

import com.example.authexample.auth.AppUser;

/** Pages guarded by role in SecurityConfig. */
@Controller
public class AccessController {

    /** Requires the "member" (or "admin") role in Auth0. */
    @GetMapping("/members")
    public String members(AppUser user, Model model) {
        model.addAttribute("name", user.displayName());
        return "members";
    }

    /** Requires the "admin" role in Auth0. */
    @GetMapping("/admin")
    public String admin(AppUser user, Model model) {
        model.addAttribute("name", user.displayName());
        return "admin";
    }

    /** Shown when a signed-in user lacks the role a page needs. */
    @GetMapping("/access-denied")
    public String accessDenied() {
        return "access-denied";
    }
}
