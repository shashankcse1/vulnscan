package com.vulnscan.server.api;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Serves the component-based team SPA (static index.html under /static).
 * Client-side routes fall through here so deep links work without a separate gateway.
 */
@Controller
public class DashboardController {

    @GetMapping({
            "/",
            "/dashboard",
            "/scans",
            "/scans/{id}",
            "/findings",
            "/repos",
            "/team",
            "/apps",
            "/edr",
            "/inventory",
            "/iast",
            "/schedules",
            "/audit",
            "/settings"
    })
    public String spa() {
        return "forward:/index.html";
    }
}
