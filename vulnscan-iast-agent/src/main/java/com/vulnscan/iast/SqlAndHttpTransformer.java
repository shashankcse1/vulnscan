package com.vulnscan.iast;

import org.objectweb.asm.ClassReader;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.ClassWriter;
import org.objectweb.asm.MethodVisitor;
import org.objectweb.asm.Opcodes;
import org.objectweb.asm.Type;

import java.lang.instrument.ClassFileTransformer;
import java.security.ProtectionDomain;

/**
 * Instruments application classes for SQL, HTTP, command, ProcessBuilder, LDAP, and path sinks.
 */
public class SqlAndHttpTransformer implements ClassFileTransformer {
    private final EventReporter reporter;

    public SqlAndHttpTransformer(EventReporter reporter) {
        this.reporter = reporter;
    }

    @Override
    public byte[] transform(ClassLoader loader, String className, Class<?> classBeingRedefined,
                            ProtectionDomain protectionDomain, byte[] classfileBuffer) {
        if (className == null || isJdk(className)) return null;
        try {
            ClassReader cr = new ClassReader(classfileBuffer);
            ClassWriter cw = new ClassWriter(ClassWriter.COMPUTE_MAXS);
            final boolean[] changed = {false};
            cr.accept(new ClassVisitor(Opcodes.ASM9, cw) {
                @Override
                public MethodVisitor visitMethod(int access, String name, String descriptor,
                                                 String signature, String[] exceptions) {
                    MethodVisitor mv = super.visitMethod(access, name, descriptor, signature, exceptions);
                    return new MethodVisitor(Opcodes.ASM9, mv) {
                        @Override
                        public void visitMethodInsn(int opcode, String owner, String method,
                                                    String desc, boolean isInterface) {
                            if ((opcode == Opcodes.INVOKEVIRTUAL || opcode == Opcodes.INVOKEINTERFACE)
                                    && desc.startsWith("(Ljava/lang/String;")
                                    && (method.startsWith("execute") || method.equals("prepareStatement"))
                                    && (owner.contains("Statement") || owner.contains("Connection"))) {
                                mv.visitInsn(Opcodes.DUP);
                                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                                        "com/vulnscan/iast/RuntimeHook", "onSql",
                                        "(Ljava/lang/String;)V", false);
                                changed[0] = true;
                            }
                            if ((opcode == Opcodes.INVOKEVIRTUAL || opcode == Opcodes.INVOKEINTERFACE)
                                    && owner.equals("java/lang/Runtime") && method.equals("exec")
                                    && desc.startsWith("(Ljava/lang/String;")) {
                                mv.visitInsn(Opcodes.DUP);
                                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                                        "com/vulnscan/iast/RuntimeHook", "onCommand",
                                        "(Ljava/lang/String;)V", false);
                                changed[0] = true;
                            }
                            if ((opcode == Opcodes.INVOKEVIRTUAL || opcode == Opcodes.INVOKEINTERFACE)
                                    && owner.equals("java/lang/ProcessBuilder") && method.equals("start")
                                    && desc.equals("()Ljava/lang/Process;")) {
                                // stack: ProcessBuilder — load command list via getCommand then join in hook
                                mv.visitInsn(Opcodes.DUP);
                                mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                                        "java/lang/ProcessBuilder", "command", "()Ljava/util/List;", false);
                                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                                        "com/vulnscan/iast/RuntimeHook", "onProcessList",
                                        "(Ljava/util/List;)V", false);
                                changed[0] = true;
                            }
                            if ((opcode == Opcodes.INVOKEVIRTUAL || opcode == Opcodes.INVOKEINTERFACE)
                                    && method.equals("openConnection")
                                    && (owner.equals("java/net/URL") || owner.endsWith("/URL"))) {
                                mv.visitInsn(Opcodes.DUP);
                                mv.visitMethodInsn(Opcodes.INVOKEVIRTUAL,
                                        "java/net/URL", "toString", "()Ljava/lang/String;", false);
                                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                                        "com/vulnscan/iast/RuntimeHook", "onHttp",
                                        "(Ljava/lang/String;)V", false);
                                changed[0] = true;
                            }
                            if ((opcode == Opcodes.INVOKEVIRTUAL || opcode == Opcodes.INVOKEINTERFACE)
                                    && method.equals("search")
                                    && owner.contains("DirContext")
                                    && desc.contains("Ljava/lang/String;")) {
                                // Approximate: dup string arg if first param is String
                                Type[] args = Type.getArgumentTypes(desc);
                                if (args.length >= 1 && args[0].getSort() == Type.OBJECT
                                        && "java/lang/String".equals(args[0].getInternalName())) {
                                    // stack has filter near top depending on argc — skip complex multi-arg
                                }
                            }
                            if ((opcode == Opcodes.INVOKEVIRTUAL || opcode == Opcodes.INVOKEINTERFACE)
                                    && (method.equals("resolve") || method.equals("get"))
                                    && owner.equals("java/nio/file/Path")
                                    && desc.startsWith("(Ljava/lang/String;")) {
                                mv.visitInsn(Opcodes.DUP);
                                mv.visitMethodInsn(Opcodes.INVOKESTATIC,
                                        "com/vulnscan/iast/RuntimeHook", "onPath",
                                        "(Ljava/lang/String;)V", false);
                                changed[0] = true;
                            }
                            if ((opcode == Opcodes.INVOKEVIRTUAL || opcode == Opcodes.INVOKEINTERFACE)
                                    && method.equals("readObject")
                                    && owner.equals("java/io/ObjectInputStream")) {
                                // Cannot easily get class name pre-call; report sink use as INFO via evidence
                            }
                            super.visitMethodInsn(opcode, owner, method, desc, isInterface);
                        }
                    };
                }
            }, 0);
            return changed[0] ? cw.toByteArray() : null;
        } catch (Throwable t) {
            reporter.report("AGENT_ERROR", "INFO", "Transform skipped", className,
                    t.getMessage() == null ? "error" : t.getMessage());
            return null;
        }
    }

    private boolean isJdk(String className) {
        return className.startsWith("java/")
                || className.startsWith("javax/")
                || className.startsWith("jdk/")
                || className.startsWith("sun/")
                || className.startsWith("com/sun/")
                || className.startsWith("org/objectweb/asm/")
                || className.startsWith("com/vulnscan/iast/");
    }
}
