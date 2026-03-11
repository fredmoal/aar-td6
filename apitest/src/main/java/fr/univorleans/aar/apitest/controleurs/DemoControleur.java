package fr.univorleans.aar.apitest.controleurs;

import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class DemoControleur {
    // demonstration d'API, sur un autre serveur
    @GetMapping("/hello")
    @PreAuthorize("hasRole('USER')")
    public ResponseEntity<String> demo() {
        return ResponseEntity.ok("Hello World");
    }
    @GetMapping("/hellochef")
    @PreAuthorize("hasRole('ADMIN')")
    public ResponseEntity<String> demoAdmin() {
        return ResponseEntity.ok("CHEF oui CHEF !");
    }
}
