package com.vulnscan.engine.enhancement;

import jakarta.annotation.PostConstruct;
import org.springframework.stereotype.Component;

import java.util.List;

/** Auto-registers dedicated deepen batch Phase 422 (E4453–E4463). */
@Component
public class EnhancementBatchPhase422Registrar {

    private final EnhancementBatchDeepenService deepenService;

    public EnhancementBatchPhase422Registrar(EnhancementBatchDeepenService deepenService) {
        this.deepenService = deepenService;
    }

    @PostConstruct
    public void register() {
        deepenService.registerBatch(422, 4453, 4463, 979,
                List.of("E4453", "E4454", "E4455", "E4456", "E4457", "E4458", "E4459", "E4460", "E4461", "E4462", "E4463"));
    }
}
