package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 688 (E7379–E7389). */
@Component
public class EnhancementBatchPhase688Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase688Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(688, 7379, 7389, 1245,
                List.of("E7379", "E7380", "E7381", "E7382", "E7383", "E7384", "E7385", "E7386", "E7387", "E7388", "E7389"));
    }
}
