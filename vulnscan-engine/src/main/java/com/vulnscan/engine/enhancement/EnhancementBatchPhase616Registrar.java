package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 616 (E6587–E6597). */
@Component
public class EnhancementBatchPhase616Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase616Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(616, 6587, 6597, 1173,
                List.of("E6587", "E6588", "E6589", "E6590", "E6591", "E6592", "E6593", "E6594", "E6595", "E6596", "E6597"));
    }
}
