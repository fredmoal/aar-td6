package fr.univorleans.aar.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;

@SpringBootApplication
public class GatewayApplication {

    @Bean
    public RouteLocator customRouteLocator(RouteLocatorBuilder builder) {
        return builder.routes()
                // 1️⃣ Route API Hello
                .route("api_route", r -> r
                        .path("/api/hello**")
                        .uri("lb://apitest")
                )
                // 2⃣ Route Authentification
                .route("auth_route", r -> r
                        .path("/api/**")
                        .uri("lb://authentification")
                )
                .build();
    }

    public static void main(String[] args) {
        SpringApplication.run(GatewayApplication.class, args);
    }

}
