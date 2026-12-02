// REASmoke.java — headless, read-only inspection of a synthetic test binary.
// @category REA
import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.FunctionIterator;
import ghidra.program.model.listing.Function;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

public class REASmoke extends GhidraScript {
    @Override
    protected void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length != 2) {
            throw new IllegalArgumentException("Expected <stage> <absolute output file>");
        }
        String stage = args[0];
        if (!"import".equals(stage) && !"reopen".equals(stage)) {
            throw new IllegalArgumentException("Unsupported stage: " + stage);
        }
        int count = currentProgram.getFunctionManager().getFunctionCount();
        if (count <= 0) {
            throw new IllegalStateException("Ghidra did not discover any functions");
        }
        long entry = currentProgram.getImageBase().getOffset();
        int memoryBlocks = currentProgram.getMemory().getBlocks().length;
        if (memoryBlocks <= 0) {
            throw new IllegalStateException("Ghidra memory map is empty");
        }
        String sha = currentProgram.getExecutableSHA256();
        String body = "{\n"
            + "  \"stage\": \"" + stage + "\",\n"
            + "  \"function_count\": " + count + ",\n"
            + "  \"memory_block_count\": " + memoryBlocks + ",\n"
            + "  \"image_base\": \"0x" + Long.toHexString(entry) + "\",\n"
            + "  \"executable_sha256\": \"" + (sha == null ? "" : sha) + "\"\n"
            + "}\n";
        Path path = Paths.get(args[1]);
        Files.writeString(path, body, StandardCharsets.UTF_8);
        println("REA synthetic Ghidra " + stage + ": " + count + " functions; " + memoryBlocks + " memory blocks");
    }
}