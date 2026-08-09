package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 403 (E4244–E4254). */
@Component
public class EnhancementBatchPhase403Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase403Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(403, 4244, 4254, 960,
                List.of("E4244", "E4245", "E4246", "E4247", "E4248", "E4249", "E4250", "E4251", "E4252", "E4253", "E4254"));
    }
}
