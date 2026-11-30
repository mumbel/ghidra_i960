/* ###
 * One-shot analysis for a raw Intel 80960 KA/KB (KX) ROM dump. Combines boot
 * annotation and missed-code discovery so they run in the right order around
 * auto-analysis:
 *
 * Phase 1 — boot record annotation (before any analysis, following Intel's
 * NINDY monitor sources KX/KX_INIT.S and KX/KX_FTBL.S):
 *   - Initialization Boot Record / system address table at the load base:
 *     SAT pointer, PRCB pointer, start_ip, cs1 checksum word, and the four
 *     embedded SAT entries at offsets 120/136/152/168.
 *   - PRCB: interrupt table, interrupt stack, segment selectors, fault table.
 *   - System procedure table and fault procedure table (48-byte header plus
 *     procedure entries; low 2 bits of each entry are the call type).
 *   - Fault table: 32 x 8-byte entries annotated with the KX fault names;
 *     local-call handlers are disassembled and labeled, system-call entries
 *     (magic 0x2bf) decoded as fault_proc_table procedure numbers.
 *   - start_ip is disassembled and followed to the REINITIALIZE IAC
 *     (0x93000000/SAT/prcb_ram/start_again_ip quad); start_again_ip is
 *     disassembled and labeled.
 *
 * Phase 2 — full auto-analysis, seeded by phase 1 so flow reaches the real
 * code first and analyzers plant less junk in code regions.
 *
 * Phase 3 — missed-code discovery, iterated with analysis until stable:
 *   - bal/balx fall-throughs (link-register calls; the callee returns via
 *     bx (g14), so the fall-through is near-certain code).
 *   - references into undefined memory whose target validates as code.
 *   - a sweep of undefined gaps: candidates anchored by a pointer word,
 *     adjacency to code, or a code-bounded gap go through validated trial
 *     disassembly; runs are kept only if they decode cleanly and end in a
 *     ret or connect into existing code, and analyzer-planted primitive or
 *     pointer data blocking an instruction is cleared and retried.
 *
 * Run once on a freshly imported, un-analyzed program (headless: -noanalysis
 * -postScript AnalyzeI960Rom.java; GUI: decline the auto-analyze prompt and
 * run this instead). Running on an already-analyzed program is safe too.
 * Every discovered seed gets an Analysis bookmark ("FindMissedCode").
 *
 * @author bigge + Claude
 * @category i960
 */

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.script.GhidraScript;
import ghidra.app.util.PseudoDisassembler;
import ghidra.program.model.address.Address;
import ghidra.program.model.address.AddressRange;
import ghidra.program.model.address.AddressSet;
import ghidra.program.model.address.AddressSetView;
import ghidra.program.model.data.ArrayDataType;
import ghidra.program.model.data.CategoryPath;
import ghidra.program.model.data.DWordDataType;
import ghidra.program.model.data.DataType;
import ghidra.program.model.data.DataTypeConflictHandler;
import ghidra.program.model.data.DataTypeManager;
import ghidra.program.model.data.DataUtilities;
import ghidra.program.model.data.Pointer32DataType;
import ghidra.program.model.data.StructureDataType;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.BookmarkType;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.listing.InstructionIterator;
import ghidra.program.model.listing.Listing;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.RefType;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceManager;
import ghidra.program.model.symbol.SourceType;
import ghidra.program.model.symbol.Symbol;

public class AnalyzeI960Rom extends GhidraScript {

	private static final CategoryPath CAT = new CategoryPath("/boot");
	private static final long REINIT_IAC = 0x93000000L;
	private static final long SYSCALL_MAGIC = 0x2bfL;
	private static final int MAX_PASSES = 16;
	private static final String BOOKMARK_CAT = "FindMissedCode";

	private static final String[] FAULT_NAMES = {
		"override",        // 0  (parallel/override, MC)
		"trace",           // 1
		"operation",       // 2
		"arithmetic",      // 3
		"floating_point",  // 4
		"constraint",      // 5
		"virtual_memory",  // 6  (MC)
		"protection",      // 7
		"machine",         // 8
		"structural",      // 9  (MC)
		"type",            // 10
		"reserved_11",     // 11
		"process",         // 12 (MC)
		"descriptor",      // 13 (MC)
		"event",           // 14 (MC)
		"reserved_15", "reserved_16", "reserved_17", "reserved_18",
		"reserved_19", "reserved_20", "reserved_21", "reserved_22",
		"reserved_23", "reserved_24", "reserved_25", "reserved_26",
		"reserved_27", "reserved_28", "reserved_29", "reserved_30",
		"reserved_31"
	};

	private Memory mem;
	private DataTypeManager dtm;
	private Listing listing;
	private PseudoDisassembler pdis;
	private Set<Long> pointedTo;
	private AddressSet found = new AddressSet();
	private int seedsBal = 0;
	private int seedsRef = 0;
	private int seedsSweep = 0;
	private int funcsMade = 0;

	@Override
	public void run() throws Exception {
		mem = currentProgram.getMemory();
		dtm = currentProgram.getDataTypeManager();
		listing = currentProgram.getListing();
		pdis = new PseudoDisassembler(currentProgram);

		println("=== phase 1: boot record annotation ===");
		if (!annotateBootRecord()) {
			return;
		}

		println("=== phase 2: auto-analysis ===");
		analyzeAll(currentProgram);

		println("=== phase 3: missed-code discovery ===");
		findMissedCode();
	}

	// =====================================================================
	// Phase 1 — boot record annotation (NINDY KX_INIT.S / KX_FTBL.S layout)
	// =====================================================================

	private boolean annotateBootRecord() throws Exception {
		// --- locate the initialization boot record (address 0 on KA/KB) ---
		Address base = addr(0);
		if (!mem.contains(base)) {
			base = currentProgram.getMinAddress();
			printerr("Address 0 not in memory; falling back to " + base);
		}

		long sat = u32(base.add(0));
		long prcb = u32(base.add(4));
		long startIp = u32(base.add(12));
		long cs1 = u32(base.add(16));

		println(String.format("IBR @ %s: SAT=0x%x PRCB=0x%x start_ip=0x%x cs1=0x%x",
			base, sat, prcb, startIp, cs1));

		boolean csOk = ((sat + prcb + startIp + cs1) & 0xffffffffL) == 0;
		if (!csOk) {
			printerr("WARNING: cs1 != -(SAT + PRCB + start_ip); this may not be a KX boot image");
		}
		if (!valid(sat) || !valid(prcb) || !valid(startIp)) {
			printerr("IBR pointers fall outside memory - aborting");
			return false;
		}

		// --- data types ---
		DataType dword = DWordDataType.dataType;
		DataType ptr = Pointer32DataType.dataType;

		StructureDataType satEntry = new StructureDataType(CAT, "sat_entry", 0, dtm);
		satEntry.add(ptr, 4, "table", "pointer half of an 8-byte SAT descriptor");
		satEntry.add(dword, 4, "magic", "descriptor type word (e.g. 0x304000fb / 0xfc00fb / 0xfc00a3)");

		StructureDataType ibr = new StructureDataType(CAT, "system_address_table", 0, dtm);
		ibr.add(ptr, 4, "sat", "0: system address table pointer (self)");
		ibr.add(ptr, 4, "prcb", "4: PRCB pointer");
		ibr.add(dword, 4, "check_word0", "8");
		ibr.add(ptr, 4, "start_ip", "12: first instruction pointer");
		ibr.add(dword, 4, "cs1", "16: checksum, cs1 = -(SAT + PRCB + start_ip)");
		ibr.add(dword, 4, "check_word2", "20");
		ibr.add(dword, 4, "check_word3", "24");
		ibr.add(dword, 4, "check_word4", "28: -1");
		ibr.add(new ArrayDataType(dword, 4, 4, dtm), 16, "config", "32: NINDY config words / unused");
		ibr.add(new ArrayDataType(dword, 18, 4, dtm), 72, "reserved_48", "48");
		ibr.add(satEntry, 8, "sat_entry_120", "120: selector 0x1ff -> system procedure table");
		ibr.add(new ArrayDataType(dword, 2, 4, dtm), 8, "pad_128", "128");
		ibr.add(satEntry, 8, "sat_entry_136", "136: SAT self reference");
		ibr.add(new ArrayDataType(dword, 2, 4, dtm), 8, "pad_144", "144");
		ibr.add(satEntry, 8, "sat_entry_152", "152: selector 0x27f -> system procedure table");
		ibr.add(new ArrayDataType(dword, 2, 4, dtm), 8, "pad_160", "160");
		ibr.add(satEntry, 8, "sat_entry_168", "168: selector 0x2bf -> fault procedure table");

		StructureDataType prcbDt = new StructureDataType(CAT, "prcb", 0, dtm);
		prcbDt.add(dword, 4, "reserved_0", "0");
		prcbDt.add(dword, 4, "processor_controls", "4: magic (NINDY inits to 0x0c)");
		prcbDt.add(dword, 4, "reserved_8", "8");
		prcbDt.add(dword, 4, "reserved_12", "12");
		prcbDt.add(dword, 4, "reserved_16", "16");
		prcbDt.add(ptr, 4, "intr_table", "20: interrupt table address");
		prcbDt.add(ptr, 4, "intr_stack", "24: interrupt stack pointer");
		prcbDt.add(dword, 4, "reserved_28", "28");
		prcbDt.add(dword, 4, "region_0_ss", "32: segment selector 0x1ff (SAT offset zero)");
		prcbDt.add(dword, 4, "sys_proc_table_ss", "36: segment selector 0x27f (system procedure table)");
		prcbDt.add(ptr, 4, "fault_table", "40: fault table address");
		prcbDt.add(dword, 4, "reserved_44", "44");
		prcbDt.add(new ArrayDataType(dword, 3, 4, dtm), 12, "reserved_48", "48");
		prcbDt.add(dword, 4, "reserved_60", "60");
		prcbDt.add(new ArrayDataType(dword, 2, 4, dtm), 8, "reserved_64", "64");
		prcbDt.add(dword, 4, "reserved_72", "72");
		prcbDt.add(dword, 4, "reserved_76", "76");
		prcbDt.add(new ArrayDataType(dword, 12, 4, dtm), 48, "resumption_record", "80: scratch (resumption)");
		prcbDt.add(new ArrayDataType(dword, 12, 4, dtm), 48, "error_record", "128: scratch (error)");

		StructureDataType procHdr = new StructureDataType(CAT, "proc_table_header", 0, dtm);
		procHdr.add(dword, 4, "reserved_0", "0");
		procHdr.add(dword, 4, "reserved_4", "4");
		procHdr.add(dword, 4, "reserved_8", "8");
		procHdr.add(dword, 4, "supervisor_stack", "12: supervisor stack pointer (bit 0 = trace enable)");
		procHdr.add(new ArrayDataType(dword, 8, 4, dtm), 32, "preserved", "16");

		StructureDataType faultEntry = new StructureDataType(CAT, "fault_table_entry", 0, dtm);
		faultEntry.add(dword, 4, "handler", "local entry: handler address | type; system entry: (proc# << 2) | 2");
		faultEntry.add(dword, 4, "magic", "0 = local call, 0x2bf = call via fault procedure table");

		StructureDataType faultTableDt = new StructureDataType(CAT, "fault_table", 0, dtm);
		for (int i = 0; i < 32; i++) {
			faultTableDt.add(faultEntry, 8, FAULT_NAMES[i] + "_fault", "entry " + i);
		}

		StructureDataType iacDt = new StructureDataType(CAT, "reinitialize_iac", 0, dtm);
		iacDt.add(dword, 4, "iac_code", "0x93000000 = REINITIALIZE PROCESSOR");
		iacDt.add(ptr, 4, "sat", "system address table");
		iacDt.add(ptr, 4, "prcb", "(RAM copy of the) PRCB to reinitialize with");
		iacDt.add(ptr, 4, "start_ip", "instruction pointer to resume at (start_again_ip)");

		StructureDataType intrDt = new StructureDataType(CAT, "interrupt_table", 0, dtm);
		intrDt.add(dword, 4, "pending_priorities", "0");
		intrDt.add(new ArrayDataType(dword, 8, 4, dtm), 32, "pending_interrupts", "4");
		intrDt.add(new ArrayDataType(ptr, 248, 4, dtm), 992, "vectors", "36: vectors 8..255");

		dtm.addDataType(satEntry, DataTypeConflictHandler.REPLACE_HANDLER);
		dtm.addDataType(faultEntry, DataTypeConflictHandler.REPLACE_HANDLER);

		// --- apply: system address table / IBR ---
		place(base, ibr, "system_address_table",
			"i960 KX initialization boot record / system address table\n" +
			"(layout per Intel NINDY KX/KX_INIT.S)");
		setEOLComment(base.add(16), String.format("cs1 = -(SAT + PRCB + start_ip)%s",
			csOk ? " [checksum OK]" : " [CHECKSUM MISMATCH]"));

		long sysProc = u32(base.add(120));
		long faultProc = u32(base.add(168));

		// --- PRCB ---
		Address prcbAddr = addr(prcb);
		place(prcbAddr, prcbDt, "prcb_ptr", "i960 KX Processor Control Block (PRCB)");
		long intrTable = u32(prcbAddr.add(20));
		long intrStack = u32(prcbAddr.add(24));
		long faultTable = u32(prcbAddr.add(40));
		println(String.format("PRCB: intr_table=0x%x intr_stack=0x%x fault_table=0x%x",
			intrTable, intrStack, faultTable));

		// --- procedure tables ---
		if (valid(sysProc)) {
			place(addr(sysProc), procHdr, "sys_proc_table",
				"i960 system procedure table (used by calls; supervisor entries)");
			annotateProcEntries(addr(sysProc), "sys_proc");
		}
		if (valid(faultProc)) {
			place(addr(faultProc), procHdr, "fault_proc_table",
				"i960 fault procedure table (fault/trace handlers, no tracing of fault events)");
		}
		List<Long> faultProcEntries = valid(faultProc)
				? annotateProcEntries(addr(faultProc), "fault_proc") : new ArrayList<>();

		// --- fault table ---
		if (valid(faultTable)) {
			Address ft = addr(faultTable);
			place(ft, faultTableDt, "fault_table",
				"i960 fault table: 32 x {handler, magic} entries\n" +
				"(names per Intel NINDY KX/KX_FTBL.S)");
			for (int i = 0; i < 32; i++) {
				Address ea = ft.add(i * 8);
				long w0 = u32(ea);
				long w1 = u32(ea.add(4));
				String name = FAULT_NAMES[i];
				if (w1 == SYSCALL_MAGIC) {
					long procNum = w0 >> 2;
					String c = String.format("%s fault: system-call entry, fault_proc_table proc #%d", name, procNum);
					if (procNum < faultProcEntries.size()) {
						c += String.format(" (handler 0x%x)", faultProcEntries.get((int) procNum) & ~3L);
					}
					setEOLComment(ea, c);
				}
				else if (w1 == 0 && w0 != 0 && valid(w0 & ~3L)) {
					Address h = addr(w0 & ~3L);
					setEOLComment(ea, String.format("%s fault: local-call entry -> %s", name, h));
					currentProgram.getReferenceManager()
						.addMemoryReference(ea, h, RefType.DATA, SourceType.ANALYSIS, 0);
					makeHandler(h, name + "_fault_handler");
				}
				else if (w0 != 0 || w1 != 0) {
					setEOLComment(ea, String.format("%s fault: unrecognized entry (0x%x, 0x%x)", name, w0, w1));
				}
				else {
					setEOLComment(ea, name + " fault: unused");
				}
			}
		}
		else {
			printerr("fault table pointer 0x" + Long.toHexString(faultTable) + " not in memory");
		}

		// --- interrupt table / stacks ---
		if (valid(intrTable) && mem.contains(addr(intrTable).add(1027))) {
			place(addr(intrTable), intrDt, "intr_table", "i960 interrupt table (1028 bytes)");
		}
		else {
			println("intr_table (0x" + Long.toHexString(intrTable) + ") outside loaded memory - not typed");
		}
		labelIfPresent(intrStack, "intr_stack");

		// --- start_ip ---
		Address startAddr = addr(startIp);
		disassemble(startAddr);
		extendBalFallthroughs(startAddr);
		makeHandler(startAddr, "start_ip");
		setPlateComment(startAddr, "Processor begins execution here after reset (IBR word 3)");

		// --- follow start_ip to the REINITIALIZE IAC -> start_again_ip ---
		Address iacAddr = findReinitIacByFlow(startAddr);
		if (iacAddr == null) {
			iacAddr = findReinitIacByScan(sat);
			if (iacAddr != null) {
				println("REINITIALIZE IAC located by memory scan at " + iacAddr);
			}
		}
		if (iacAddr != null) {
			long prcbRam = u32(iacAddr.add(8));
			long startAgain = u32(iacAddr.add(12));
			place(iacAddr, iacDt, "reinitialize_iac",
				"REINITIALIZE PROCESSOR IAC message, sent to 0xff000010 via synmovq.\n" +
				"Restarts the processor with the RAM PRCB and start_again_ip.");
			labelIfPresent(prcbRam, "prcb_ram");
			if (!valid(prcbRam)) {
				println("prcb_ram = 0x" + Long.toHexString(prcbRam) + " (RAM, outside loaded memory)");
			}
			if (valid(startAgain)) {
				Address sa = addr(startAgain);
				disassemble(sa);
				extendBalFallthroughs(sa);
				makeHandler(sa, "start_again_ip");
				setPlateComment(sa, "Execution resumes here after the REINITIALIZE IAC (reinitialize_iac.start_ip)");
				println("start_again_ip = " + sa);
			}
			else {
				printerr("start_again_ip 0x" + Long.toHexString(startAgain) + " not in memory");
			}
		}
		else {
			printerr("Could not locate the REINITIALIZE IAC (0x93000000 quad) - no start_again_ip label");
		}

		println("annotation done: system_address_table=" + base + " prcb_ptr=" + addr(prcb) +
			" start_ip=" + startAddr +
			(valid(sysProc) ? " sys_proc_table=" + addr(sysProc) : "") +
			(valid(faultProc) ? " fault_proc_table=" + addr(faultProc) : "") +
			(valid(faultTable) ? " fault_table=" + addr(faultTable) : ""));
		return true;
	}

	/** Type the procedure entries after a proc-table header; returns the raw entry words. */
	private List<Long> annotateProcEntries(Address table, String tag) throws Exception {
		List<Long> entries = new ArrayList<>();
		long ss = u32(table.add(12));
		if (ss != 0) {
			labelIfPresent(ss & ~3L, "trap_stack");
		}
		for (int i = 0; i < 260; i++) {
			Address ea = table.add(48 + i * 4);
			if (!mem.contains(ea)) {
				break;
			}
			long w = u32(ea);
			long target = w & ~3L;
			int type = (int) (w & 3);
			// stop at the first word that can't be a procedure entry
			// (keep at least 2 slots: NINDY defines fault + trace handlers)
			if (w == 0 && i >= 2) {
				break;
			}
			if (w != 0 && !valid(target)) {
				break;
			}
			DataUtilities.createData(currentProgram, ea, DWordDataType.dataType, -1,
				DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
			if (w == 0) {
				setEOLComment(ea, String.format("%s entry %d: unused", tag, i));
			}
			else {
				String kind = (type == 2) ? "supervisor call" : (type == 0) ? "local call" : "type " + type;
				setEOLComment(ea, String.format("%s entry %d: %s -> 0x%x", tag, i, kind, target));
				currentProgram.getReferenceManager()
					.addMemoryReference(ea, addr(target), RefType.DATA, SourceType.ANALYSIS, 0);
				makeHandler(addr(target), String.format("%s_%d", tag, i));
			}
			entries.add(w);
		}
		return entries;
	}

	/** Disassemble at addr and ensure a function with the given default name exists. */
	private void makeHandler(Address a, String name) throws Exception {
		disassemble(a);
		Function f = getFunctionAt(a);
		if (f == null) {
			f = createFunction(a, null);
		}
		Symbol s = getSymbolAt(a);
		if (s == null || s.getSource() == SourceType.DEFAULT || s.getSource() == SourceType.ANALYSIS) {
			if (f != null) {
				f.setName(name, SourceType.ANALYSIS);
			}
			else {
				currentProgram.getSymbolTable().createLabel(a, name, SourceType.ANALYSIS);
			}
		}
	}

	/**
	 * Older i960 SLEIGH revisions model bal/balx as unconditional jumps with no
	 * fall-through, so disassembly stops after the first bal even though the
	 * callee returns via bx (g14). Keep resuming disassembly after every
	 * bal/balx until stable. (With bal modeled as a call this is a no-op.)
	 */
	private void extendBalFallthroughs(Address startAddr) throws Exception {
		for (int pass = 0; pass < 64 && !monitor.isCancelled(); pass++) {
			boolean changed = false;
			InstructionIterator it = listing.getInstructions(startAddr, true);
			int count = 0;
			while (it.hasNext() && count++ < 4096) {
				Instruction ins = it.next();
				if (ins.getMinAddress().subtract(startAddr) > 0x20000) {
					break;
				}
				String m = ins.getMnemonicString().toLowerCase();
				if ((m.equals("bal") || m.equals("balx")) && ins.getFallThrough() == null) {
					Address next = ins.getMaxAddress().add(1);
					if (getInstructionAt(next) == null &&
						listing.getUndefinedDataAt(next) != null) {
						disassemble(next);
						changed = true;
					}
				}
			}
			if (!changed) {
				break;
			}
		}
	}

	/**
	 * Walk the disassembly from start_ip looking for the synmovq that sends the
	 * REINITIALIZE IAC, then back-track to the lda that loads the message address.
	 */
	private Address findReinitIacByFlow(Address startAddr) throws Exception {
		InstructionIterator it = listing.getInstructions(startAddr, true);
		List<Instruction> window = new ArrayList<>();
		int count = 0;
		while (it.hasNext() && count++ < 4096 && !monitor.isCancelled()) {
			Instruction ins = it.next();
			if (ins.getMinAddress().subtract(startAddr) > 0x20000) {
				break;
			}
			if (ins.getMnemonicString().equalsIgnoreCase("synmovq")) {
				Register src = null;
				Object[] ops = ins.getOpObjects(1);
				for (Object o : ops) {
					if (o instanceof Register) {
						src = (Register) o;
					}
				}
				Address msg = (src != null) ? findRegisterLoad(window, src) : null;
				if (msg != null && valid(msg.getOffset()) && u32(msg) == REINIT_IAC) {
					return msg;
				}
			}
			window.add(ins);
			if (window.size() > 32) {
				window.remove(0);
			}
		}
		return null;
	}

	/** Search backwards through recent instructions for "lda <addr>, reg". */
	private Address findRegisterLoad(List<Instruction> window, Register reg) {
		for (int i = window.size() - 1; i >= 0; i--) {
			Instruction ins = window.get(i);
			boolean writesReg = false;
			for (Object o : ins.getResultObjects()) {
				if (reg.equals(o)) {
					writesReg = true;
				}
			}
			if (!writesReg) {
				continue;
			}
			for (Object o : ins.getInputObjects()) {
				if (o instanceof Address) {
					return (Address) o;
				}
				if (o instanceof Scalar) {
					return addr(((Scalar) o).getUnsignedValue());
				}
			}
			return null;
		}
		return null;
	}

	/** Fallback: scan initialized memory for the 16-byte-aligned {0x93000000, SAT, ...} quad. */
	private Address findReinitIacByScan(long sat) throws Exception {
		for (MemoryBlock block : mem.getBlocks()) {
			if (!block.isInitialized()) {
				continue;
			}
			Address a = block.getStart();
			long size = block.getSize();
			for (long off = 0; off + 16 <= size; off += 16) {
				if (monitor.isCancelled()) {
					return null;
				}
				Address p = a.add(off);
				if (u32(p) == REINIT_IAC && u32(p.add(4)) == sat) {
					return p;
				}
			}
		}
		return null;
	}

	private Data place(Address a, DataType dt, String label, String plate) throws Exception {
		Data d = DataUtilities.createData(currentProgram, a, dt, -1,
			DataUtilities.ClearDataMode.CLEAR_ALL_CONFLICT_DATA);
		Symbol existing = getSymbolAt(a);
		currentProgram.getSymbolTable().createLabel(a, label, SourceType.ANALYSIS);
		if (existing == null || existing.getSource() == SourceType.DEFAULT) {
			Symbol s = getSymbol(label, null);
			if (s != null) {
				s.setPrimary();
			}
		}
		setPlateComment(a, plate);
		println(label + " @ " + a);
		return d;
	}

	private void labelIfPresent(long offset, String name) throws Exception {
		if (valid(offset)) {
			currentProgram.getSymbolTable().createLabel(addr(offset), name, SourceType.ANALYSIS);
			println(name + " @ 0x" + Long.toHexString(offset));
		}
	}

	// =====================================================================
	// Phase 3 — missed-code discovery
	// =====================================================================

	private void findMissedCode() throws Exception {
		long before = countInstructions();
		pointedTo = collectPointerTargets();
		println("pointer-like words targeting memory: " + pointedTo.size());

		// outer rounds: our new code queues follow-on auto-analysis (function
		// creation, reference propagation), which in turn exposes new seeds —
		// keep going while either side is still producing code
		for (int round = 1; round <= 8 && !monitor.isCancelled(); round++) {
			boolean roundChanged = false;
			for (int pass = 1; pass <= MAX_PASSES && !monitor.isCancelled(); pass++) {
				monitor.setMessage("FindMissedCode round " + round + " pass " + pass);
				boolean changed = false;
				changed |= seedBalFallthroughs();
				changed |= seedReferencesIntoUndefined();
				changed |= sweepUndefinedGaps();
				roundChanged |= changed;
				if (!changed) {
					println("round " + round + " stable after pass " + pass);
					break;
				}
			}
			long beforeAnalysis = countInstructions();
			analyzeChanges(currentProgram); // let queued analyzers settle before the next round
			boolean analysisChanged = countInstructions() != beforeAnalysis;
			if (round > 1 && !roundChanged && !analysisChanged) {
				break;
			}
		}

		long after = countInstructions();
		println(String.format(
			"done: %d new instructions (%d -> %d); seeds: %d bal fall-throughs, %d referenced targets, %d gap-sweep hits; %d functions created",
			after - before, before, after, seedsBal, seedsRef, seedsSweep, funcsMade));
		println("new code bytes: " + found.getNumAddresses() + " in " + found.getNumAddressRanges() + " ranges");
	}

	/** Every 4-aligned word in initialized memory that hits a 4-aligned memory address. */
	private Set<Long> collectPointerTargets() throws Exception {
		Set<Long> targets = new HashSet<>();
		for (MemoryBlock block : mem.getBlocks()) {
			if (!block.isInitialized()) {
				continue;
			}
			Address a = block.getStart();
			long size = block.getSize();
			for (long off = 0; off + 4 <= size; off += 4) {
				long w = mem.getInt(a.add(off)) & 0xffffffffL;
				if (w != 0 && (w & 3) == 0 && mem.contains(addr(w))) {
					targets.add(w);
				}
			}
		}
		return targets;
	}

	/** Resume disassembly after bal/balx (link-register calls modeled as jumps). */
	private boolean seedBalFallthroughs() throws Exception {
		boolean changed = false;
		InstructionIterator it = listing.getInstructions(true);
		while (it.hasNext() && !monitor.isCancelled()) {
			Instruction ins = it.next();
			String m = ins.getMnemonicString().toLowerCase();
			if ((m.equals("bal") || m.equals("balx")) && ins.getFallThrough() == null) {
				Address next = ins.getMaxAddress().add(1);
				// a bal callee returns via bx (g14), so the fall-through is
				// near-certain code; the validated trial replaces the pseudo
				// check, which has false negatives on chained bal islands
				if (isUndefined(next) && trialDisassemble(next)) {
					seedsBal++;
					changed = true;
				}
			}
		}
		return changed;
	}

	/** Branch/call targets and data pointers that land in undefined memory. */
	private boolean seedReferencesIntoUndefined() throws Exception {
		boolean changed = false;
		ReferenceManager refMgr = currentProgram.getReferenceManager();
		AddressSetView undef = listing.getUndefinedRanges(initializedSet(), true, monitor);
		for (Address to : (Iterable<Address>) () -> refMgr.getReferenceDestinationIterator(undef, true)) {
			if (monitor.isCancelled()) {
				break;
			}
			if ((to.getOffset() & 3) != 0 || !isUndefined(to)) {
				continue;
			}
			boolean isCallLike = false;
			boolean isFlow = false;
			for (Reference r : refMgr.getReferencesTo(to)) {
				if (r.getReferenceType().isFlow()) {
					isFlow = true;
					isCallLike |= r.getReferenceType().isCall();
				}
			}
			// pure data refs (pointers) must validate as a whole subroutine;
			// flow refs already carry intent, isValidCode is enough
			if (isFlow ? pdis.isValidCode(to) : pdis.isValidSubroutine(to, true)) {
				if (doDisassemble(to, "referenced code")) {
					seedsRef++;
					changed = true;
					if ((isCallLike || !isFlow) && getFunctionAt(to) == null) {
						Function f = createFunction(to, null);
						if (f != null) {
							funcsMade++;
						}
					}
				}
			}
		}
		return changed;
	}

	/**
	 * Sweep undefined gaps. Two accept paths:
	 *  - pseudo-validated: candidate is anchored (pointed to, or near code) or
	 *    inside a code-bounded gap, and the pseudo-disassembler validates it.
	 *  - trial: inside a code-bounded gap (or strongly anchored), the pseudo
	 *    validator has false negatives (dispatch islands whose flow joins other
	 *    code), so disassemble for real and keep the result only if it decodes
	 *    cleanly and terminates properly or connects to existing code.
	 */
	private boolean sweepUndefinedGaps() throws Exception {
		boolean changed = false;
		AddressSetView undef = listing.getUndefinedRanges(initializedSet(), true, monitor);
		for (AddressRange range : undef) {
			boolean bounded = isCodeBoundedGap(range);
			Address a = range.getMinAddress();
			long rem = a.getOffset() & 3;
			if (rem != 0) {
				a = a.add(4 - rem);
			}
			while (a.compareTo(range.getMaxAddress()) < 0 && !monitor.isCancelled()) {
				if (!isUndefined(a)) { // may have been consumed by an earlier hit
					a = a.add(4);
					continue;
				}
				long w = mem.getInt(a) & 0xffffffffL;
				if (w == 0 || w == 0xffffffffL) {
					a = a.add(4);
					continue;
				}
				boolean pointed = pointedTo.contains(a.getOffset());
				boolean adjacent = adjacentToCode(a);
				// strong anchors go straight to validated trial disassembly;
				// weak anchors (merely near code) must pass the pseudo check first
				boolean eligible = pointed || adjacent || bounded ||
					(followsCode(a) && pdis.isValidSubroutine(a, true));
				boolean accepted = eligible && trialDisassemble(a);
				if (accepted) {
					seedsSweep++;
					changed = true;
					if (pointed && getFunctionAt(a) == null) {
						Function f = createFunction(a, null);
						if (f != null) {
							funcsMade++;
						}
					}
					continue; // the isUndefined() check above walks past the new code
				}
				a = a.add(4);
			}
		}
		return changed;
	}

	/** Undefined range with instructions on both sides — a hole in the code region. */
	private boolean isCodeBoundedGap(AddressRange range) {
		if (range.getLength() > 0x2000) {
			return false;
		}
		Instruction prev = listing.getInstructionBefore(range.getMinAddress());
		if (prev == null || range.getMinAddress().subtract(prev.getMaxAddress()) > 0x40) {
			return false;
		}
		Instruction next = listing.getInstructionAfter(range.getMaxAddress());
		return next != null && next.getMinAddress().subtract(range.getMaxAddress()) <= 0x40;
	}

	/** Real disassembly with validation; cleared again if the result looks like data. */
	private boolean trialDisassemble(Address a) throws Exception {
		DisassembleCommand cmd = new DisassembleCommand(a, null, true);
		cmd.applyTo(currentProgram, monitor);
		AddressSetView set = cmd.getDisassembledAddressSet();
		if ((set == null || set.isEmpty()) && clearAutoDataBlocker(a)) {
			// stray analysis-created data inside the would-be instruction blocks
			// the disassembler permanently; clear it and retry once
			cmd = new DisassembleCommand(a, null, true);
			cmd.applyTo(currentProgram, monitor);
			set = cmd.getDisassembledAddressSet();
		}
		if (set == null || set.isEmpty()) {
			return false;
		}
		TrialStats stats = scanTrial(set);
		if (!stats.deadFlows.isEmpty()) {
			// a dead flow may just be another analysis-data blocker downstream;
			// clear such blockers, extend the disassembly, and rescan
			boolean repaired = false;
			for (Address dead : stats.deadFlows) {
				if (clearAutoDataBlocker(dead)) {
					DisassembleCommand fix = new DisassembleCommand(dead, null, true);
					fix.applyTo(currentProgram, monitor);
					AddressSetView more = fix.getDisassembledAddressSet();
					if (more != null && !more.isEmpty()) {
						AddressSet merged = new AddressSet(set);
						merged.add(more);
						set = merged;
						repaired = true;
					}
				}
			}
			if (repaired) {
				stats = scanTrial(set);
			}
		}
		// a run with real evidence (a ret, or a call into existing code) is
		// kept even if a couple of flow targets fail to decode (unsupported
		// opcode, or a data conflict in a followed callee); weakly-connected
		// runs get no tolerance
		int allowedDead = (stats.terminal || stats.callConnected) ? Math.max(2, stats.count / 32) : 0;
		boolean ok = stats.count >= 2 && stats.deadFlows.size() <= allowedDead &&
			(stats.terminal || stats.callConnected || stats.connected);
		// bridge case: a single plain fall-through instruction (typically an
		// 8-byte MEMB load whose displacement word other code references as
		// data) sitting flush between existing code on both sides. A lone
		// conditional branch is NOT accepted this way — decoded float words
		// look exactly like one.
		if (!ok && stats.count == 1 && stats.deadFlows.isEmpty() && stats.connected &&
			adjacentToCode(a)) {
			Instruction only = listing.getInstructionAt(a);
			ok = only != null && only.getFallThrough() != null &&
				!only.getFlowType().isJump() && !only.getFlowType().isCall();
		}
		if (!ok) {
			clearTrial(set, stats.deadFlows);
			return false;
		}
		found.add(set);
		currentProgram.getBookmarkManager().setBookmark(a, BookmarkType.ANALYSIS, BOOKMARK_CAT,
			"gap sweep (trial disassembly)");
		return true;
	}

	private static class TrialStats {
		int count = 0;
		boolean terminal = false;
		boolean callConnected = false;
		boolean connected = false;
		List<Address> deadFlows = new ArrayList<>();
	}

	private TrialStats scanTrial(AddressSetView set) {
		TrialStats s = new TrialStats();
		InstructionIterator it = listing.getInstructions(set, true);
		while (it.hasNext()) {
			Instruction ins = it.next();
			s.count++;
			if (ins.getMnemonicString().equalsIgnoreCase("ret")) {
				s.terminal = true;
			}
			for (Address flow : ins.getFlows()) {
				if (listing.getInstructionAt(flow) == null) {
					s.deadFlows.add(flow); // a static flow that failed to decode
				}
				else if (!set.contains(flow)) {
					s.connected = true;
					s.callConnected |= ins.getFlowType().isCall();
				}
			}
			Address ft = ins.getFallThrough();
			if (ft != null) {
				if (listing.getInstructionAt(ft) == null) {
					s.deadFlows.add(ft);
				}
				else if (!set.contains(ft)) {
					s.connected = true;
				}
			}
		}
		return s;
	}

	/**
	 * The disassembler refuses an address whose instruction bytes overlap a
	 * defined data item ("conflicting data"). Analyzers sometimes plant a
	 * primitive right inside real code (e.g. on the displacement word of an
	 * 8-byte MEMB instruction). Clear such a blocker if it is a plain primitive
	 * with no user-defined symbol; leave user-created data alone.
	 */
	private boolean clearAutoDataBlocker(Address a) throws Exception {
		boolean cleared = false;
		for (int i = 0; i < 8; i++) {
			Data d = listing.getDefinedDataContaining(a.add(i));
			if (d == null) {
				continue;
			}
			DataType dt = d.getDataType();
			// pointers count as blockers too: analyzers plant PTR_DAT_* on the
			// displacement word of an 8-byte MEMB instruction whenever other
			// code references that word, and the pointer then blocks the whole
			// region behind it (composite/string data is still left alone)
			boolean primitive = dt instanceof ghidra.program.model.data.AbstractIntegerDataType ||
				dt instanceof ghidra.program.model.data.Undefined ||
				dt instanceof ghidra.program.model.data.Pointer;
			Symbol s = currentProgram.getSymbolTable().getPrimarySymbol(d.getMinAddress());
			boolean userNamed = s != null && s.getSource() == SourceType.USER_DEFINED;
			if (primitive && !userNamed) {
				clearListing(d.getMinAddress(), d.getMaxAddress());
				cleared = true;
			}
		}
		return cleared;
	}

	/** Undo a rejected trial: drop its error bookmarks and clear the code units. */
	private void clearTrial(AddressSetView set, List<Address> deadFlows) throws Exception {
		List<ghidra.program.model.listing.Bookmark> doomed = new ArrayList<>();
		java.util.Iterator<ghidra.program.model.listing.Bookmark> it =
			currentProgram.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);
		while (it.hasNext()) {
			ghidra.program.model.listing.Bookmark b = it.next();
			if (set.contains(b.getAddress()) || deadFlows.contains(b.getAddress())) {
				doomed.add(b);
			}
		}
		for (ghidra.program.model.listing.Bookmark b : doomed) {
			currentProgram.getBookmarkManager().removeBookmark(b);
		}
		for (AddressRange r : set) {
			clearListing(r.getMinAddress(), r.getMaxAddress());
		}
	}

	private boolean adjacentToCode(Address a) {
		Instruction prev = listing.getInstructionBefore(a);
		return prev != null && a.subtract(prev.getMaxAddress()) == 1;
	}

	private boolean followsCode(Address a) {
		Instruction prev = listing.getInstructionBefore(a);
		return prev != null && a.subtract(prev.getMaxAddress()) <= 16;
	}

	private boolean doDisassemble(Address a, String why) {
		DisassembleCommand cmd = new DisassembleCommand(a, null, true);
		if (!cmd.applyTo(currentProgram, monitor)) {
			return false;
		}
		AddressSetView set = cmd.getDisassembledAddressSet();
		if (set == null || set.isEmpty()) {
			return false;
		}
		found.add(set);
		currentProgram.getBookmarkManager().setBookmark(a, BookmarkType.ANALYSIS, BOOKMARK_CAT, why);
		return true;
	}

	private boolean isUndefined(Address a) {
		return mem.contains(a) && listing.getUndefinedDataAt(a) != null;
	}

	private AddressSet initializedSet() {
		AddressSet set = new AddressSet();
		for (MemoryBlock block : mem.getBlocks()) {
			if (block.isInitialized()) {
				set.add(block.getStart(), block.getEnd());
			}
		}
		return set;
	}

	private long countInstructions() {
		long n = 0;
		InstructionIterator it = listing.getInstructions(true);
		while (it.hasNext()) {
			it.next();
			n++;
		}
		return n;
	}

	// =====================================================================
	// shared helpers
	// =====================================================================

	private Address addr(long offset) {
		return currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(offset & 0xffffffffL);
	}

	private boolean valid(long offset) {
		return mem.contains(addr(offset));
	}

	private long u32(Address a) throws Exception {
		return mem.getInt(a) & 0xffffffffL;
	}
}
