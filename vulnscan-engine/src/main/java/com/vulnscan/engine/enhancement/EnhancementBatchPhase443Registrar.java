package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 443 (E4684–E4694). */
@Component
public class EnhancementBatchPhase443Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase443Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(443, 4684, 4694, 1000,
                List.of("E4684", "E4685", "E4686", "E4687", "E4688", "E4689", "E4690", "E4691", "E4692", "E4693", "E4694"));
    }
}
