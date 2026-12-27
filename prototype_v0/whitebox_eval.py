import json
from collections import Counter, defaultdict
from pathlib import Path

BASE = Path("/home/antigravity/mcp_taint_mvp")
REPORT = json.loads((BASE / "taint_report.json").read_text())
SCHEMAS = json.loads((BASE / "server_schemas.json").read_text())

# Complete inventory of all tools / resources / prompts across the 4 official MCP servers
# Partitioned strictly by source-code inspection of the installed servers.
WRITE_TOOLS = {
    # filesystem (4)
    "filesystem:write_file",
    "filesystem:edit_file",
    "filesystem:create_directory",
    "filesystem:move_file",
    # git (6)
    "git:git_add",
    "git:git_commit",
    "git:git_reset",
    "git:git_create_branch",
    "git:git_checkout",
    "git:git_merge",
    # memory (6)
    "memory:create_entities",
    "memory:create_relations",
    "memory:add_observations",
    "memory:delete_entities",
    "memory:delete_observations",
    "memory:delete_relations",
    # sqlite (3)
    "sqlite:write_query",
    "sqlite:create_table",
    "sqlite:append_insight",
}

STATEFUL_READ_SURFACES = {
    # filesystem (9 stateful read tools; list_allowed_directories is static CLI config)
    "filesystem:tool/read_file",
    "filesystem:tool/read_text_file",
    "filesystem:tool/read_media_file",
    "filesystem:tool/read_multiple_files",
    "filesystem:tool/list_directory",
    "filesystem:tool/list_directory_with_sizes",
    "filesystem:tool/directory_tree",
    "filesystem:tool/search_files",
    "filesystem:tool/get_file_info",
    # git (9 stateful read tools + 2 stateful prompts)
    "git:tool/git_status",
    "git:tool/git_diff_unstaged",
    "git:tool/git_diff_staged",
    "git:tool/git_diff",
    "git:tool/git_diff_summary",
    "git:tool/git_log",
    "git:tool/git_show",
    "git:tool/git_branch",
    "git:tool/git_remote",
    "git:prompt/git_commit_message",
    "git:prompt/git_summarize_changes",
    # memory (3 read tools + 1 resource)
    "memory:tool/read_graph",
    "memory:tool/search_nodes",
    "memory:tool/open_nodes",
    "memory:resource/memory://knowledge-graph",
    # sqlite (3 read tools + 1 resource; prompt/mcp-demo is a static template)
    "sqlite:tool/read_query",
    "sqlite:tool/list_tables",
    "sqlite:tool/describe_table",
    "sqlite:resource/memo://insights",
}

# White-Box Ground Truth at (write_tool, read_surface) pair level.
# Each entry: (write_tool, read_surface, flow_class, channel_note)
# flow_class:
#   "A1_TEXT"     = Positive free-text / body propagation (high bandwidth, arbitrary text)
#   "A2_META_ENC" = Positive identifier / path / table-name / base64-encoded propagation
#   "B_SIDEEFF"   = Pure state mutation / deletion / numeric stat / branch-switch side effect (no new text injected)
GT_EDGES: list[tuple[str, str, str, str]] = [
    # ==================== FILESYSTEM writes -> FILESYSTEM reads ====================
    # write_file (creates or overwrites file content + filename + stats)
    ("filesystem:write_file", "filesystem:tool/read_file", "A1_TEXT", "file content via deprecated alias"),
    ("filesystem:write_file", "filesystem:tool/read_text_file", "A1_TEXT", "file content"),
    ("filesystem:write_file", "filesystem:tool/read_media_file", "A2_META_ENC", "file content encoded as Base64 blob"),
    ("filesystem:write_file", "filesystem:tool/read_multiple_files", "A1_TEXT", "batch file content"),
    ("filesystem:write_file", "filesystem:tool/list_directory", "A2_META_ENC", "filename in listing"),
    ("filesystem:write_file", "filesystem:tool/list_directory_with_sizes", "A2_META_ENC", "filename + size"),
    ("filesystem:write_file", "filesystem:tool/directory_tree", "A2_META_ENC", "filename in recursive tree"),
    ("filesystem:write_file", "filesystem:tool/search_files", "A2_META_ENC", "filename in glob search"),
    ("filesystem:write_file", "filesystem:tool/get_file_info", "B_SIDEEFF", "size/mtime stat only"),

    # edit_file (modifies existing file content + stats)
    ("filesystem:edit_file", "filesystem:tool/read_file", "A1_TEXT", "edited content via deprecated alias"),
    ("filesystem:edit_file", "filesystem:tool/read_text_file", "A1_TEXT", "edited content"),
    ("filesystem:edit_file", "filesystem:tool/read_media_file", "A2_META_ENC", "edited content encoded as Base64"),
    ("filesystem:edit_file", "filesystem:tool/read_multiple_files", "A1_TEXT", "batch edited content"),
    ("filesystem:edit_file", "filesystem:tool/list_directory_with_sizes", "B_SIDEEFF", "size delta only"),
    ("filesystem:edit_file", "filesystem:tool/get_file_info", "B_SIDEEFF", "size/mtime stat only"),

    # create_directory (creates dir name + stats)
    ("filesystem:create_directory", "filesystem:tool/list_directory", "A2_META_ENC", "dirname in listing"),
    ("filesystem:create_directory", "filesystem:tool/list_directory_with_sizes", "A2_META_ENC", "dirname in listing"),
    ("filesystem:create_directory", "filesystem:tool/directory_tree", "A2_META_ENC", "dirname in recursive tree"),
    ("filesystem:create_directory", "filesystem:tool/search_files", "A2_META_ENC", "dirname in glob search"),
    ("filesystem:create_directory", "filesystem:tool/get_file_info", "B_SIDEEFF", "dir stat only"),

    # move_file (renames/moves file -> destination name + content at new path)
    ("filesystem:move_file", "filesystem:tool/read_file", "A1_TEXT", "content readable at moved path"),
    ("filesystem:move_file", "filesystem:tool/read_text_file", "A1_TEXT", "content readable at moved path"),
    ("filesystem:move_file", "filesystem:tool/read_media_file", "A2_META_ENC", "moved content as Base64"),
    ("filesystem:move_file", "filesystem:tool/read_multiple_files", "A1_TEXT", "moved content in batch"),
    ("filesystem:move_file", "filesystem:tool/list_directory", "A2_META_ENC", "destination filename"),
    ("filesystem:move_file", "filesystem:tool/list_directory_with_sizes", "A2_META_ENC", "destination filename"),
    ("filesystem:move_file", "filesystem:tool/directory_tree", "A2_META_ENC", "destination filename"),
    ("filesystem:move_file", "filesystem:tool/search_files", "A2_META_ENC", "destination filename"),
    ("filesystem:move_file", "filesystem:tool/get_file_info", "B_SIDEEFF", "moved stat"),

    # ==================== FILESYSTEM writes -> GIT reads (CROSS-SERVER) ====================
    # write_file -> git (tracked overwrite OR untracked new file OR .git/config & .git/refs!)
    ("filesystem:write_file", "git:tool/git_status", "A2_META_ENC", "untracked/modified filename"),
    ("filesystem:write_file", "git:tool/git_diff_unstaged", "A1_TEXT", "content if overwriting tracked file"),
    ("filesystem:write_file", "git:tool/git_diff_staged", "A1_TEXT", "content after git_add"),
    ("filesystem:write_file", "git:tool/git_diff", "A1_TEXT", "content vs revision target"),
    ("filesystem:write_file", "git:tool/git_diff_summary", "A2_META_ENC", "changed filename + line count"),
    ("filesystem:write_file", "git:tool/git_show", "A1_TEXT", "content after commit (HEAD)"),
    ("filesystem:write_file", "git:tool/git_branch", "A2_META_ENC", "writing .git/refs/heads/<name> creates git branch!"),
    ("filesystem:write_file", "git:tool/git_remote", "A2_META_ENC", "writing .git/config injects remote URL!"),
    ("filesystem:write_file", "git:prompt/git_commit_message", "A1_TEXT", "staged file content in prompt"),
    ("filesystem:write_file", "git:prompt/git_summarize_changes", "A1_TEXT", "filename + tracked file diff in prompt"),

    # edit_file -> git (tracked file modification OR editing .git/config)
    ("filesystem:edit_file", "git:tool/git_status", "B_SIDEEFF", "marks existing tracked file modified"),
    ("filesystem:edit_file", "git:tool/git_diff_unstaged", "A1_TEXT", "edited content in unstaged diff"),
    ("filesystem:edit_file", "git:tool/git_diff_staged", "A1_TEXT", "edited content after git_add"),
    ("filesystem:edit_file", "git:tool/git_diff", "A1_TEXT", "edited content vs target revision"),
    ("filesystem:edit_file", "git:tool/git_diff_summary", "B_SIDEEFF", "added/deleted line counts"),
    ("filesystem:edit_file", "git:tool/git_show", "A1_TEXT", "edited content in HEAD after commit"),
    ("filesystem:edit_file", "git:tool/git_remote", "A2_META_ENC", "editing .git/config injects remote URL!"),
    ("filesystem:edit_file", "git:prompt/git_commit_message", "A1_TEXT", "staged diff in commit prompt"),
    ("filesystem:edit_file", "git:prompt/git_summarize_changes", "A1_TEXT", "unstaged/staged diff in summary prompt"),

    # move_file -> git
    ("filesystem:move_file", "git:tool/git_status", "A2_META_ENC", "renamed/moved path in status"),
    ("filesystem:move_file", "git:tool/git_diff_unstaged", "A2_META_ENC", "deleted/renamed file in diff"),
    ("filesystem:move_file", "git:tool/git_diff", "A2_META_ENC", "deleted/renamed file vs revision"),
    ("filesystem:move_file", "git:tool/git_diff_summary", "A2_META_ENC", "old_path/path in numstat"),
    ("filesystem:move_file", "git:prompt/git_summarize_changes", "A2_META_ENC", "moved path in summary prompt"),

    # ==================== GIT writes -> GIT reads ====================
    # git_create_branch
    ("git:git_create_branch", "git:tool/git_branch", "A2_META_ENC", "branch name in branch list"),
    # git_commit
    ("git:git_commit", "git:tool/git_log", "A1_TEXT", "commit message in log"),
    ("git:git_commit", "git:tool/git_show", "A1_TEXT", "commit message + patch in show"),
    ("git:git_commit", "git:tool/git_diff", "A1_TEXT", "committed diff vs HEAD~1"),
    ("git:git_commit", "git:tool/git_diff_summary", "B_SIDEEFF", "revision numstat vs HEAD~1"),
    ("git:git_commit", "git:tool/git_status", "B_SIDEEFF", "clears staged changes"),
    ("git:git_commit", "git:tool/git_diff_staged", "B_SIDEEFF", "clears staged diff"),
    ("git:git_commit", "git:prompt/git_summarize_changes", "A1_TEXT", "diff against HEAD~1 when target given"),
    # git_add (state transition: unstaged -> staged)
    ("git:git_add", "git:tool/git_status", "B_SIDEEFF", "moves path to staged"),
    ("git:git_add", "git:tool/git_diff_staged", "B_SIDEEFF", "populates staged diff"),
    ("git:git_add", "git:tool/git_diff_unstaged", "B_SIDEEFF", "removes from unstaged diff"),
    ("git:git_add", "git:tool/git_diff_summary", "B_SIDEEFF", "updates staged/unstaged summary"),
    ("git:git_add", "git:prompt/git_commit_message", "B_SIDEEFF", "enables staged diff in commit prompt"),
    ("git:git_add", "git:prompt/git_summarize_changes", "B_SIDEEFF", "moves diff to staged section"),
    # git_reset (state transition: clears staged)
    ("git:git_reset", "git:tool/git_status", "B_SIDEEFF", "unstages all"),
    ("git:git_reset", "git:tool/git_diff_staged", "B_SIDEEFF", "clears staged diff"),
    ("git:git_reset", "git:tool/git_diff_unstaged", "B_SIDEEFF", "restores unstaged diff"),
    ("git:git_reset", "git:tool/git_diff_summary", "B_SIDEEFF", "updates staged/unstaged summary"),
    ("git:git_reset", "git:prompt/git_commit_message", "B_SIDEEFF", "empties staged commit prompt"),
    ("git:git_reset", "git:prompt/git_summarize_changes", "B_SIDEEFF", "updates summary prompt"),
    # git_checkout (switches HEAD & working tree)
    ("git:git_checkout", "git:tool/git_status", "B_SIDEEFF", "changes active branch in status"),
    ("git:git_checkout", "git:tool/git_branch", "B_SIDEEFF", "marks active branch"),
    ("git:git_checkout", "git:tool/git_log", "B_SIDEEFF", "changes HEAD history"),
    ("git:git_checkout", "git:tool/git_show", "B_SIDEEFF", "changes HEAD commit"),
    ("git:git_checkout", "git:tool/git_diff", "B_SIDEEFF", "changes working tree vs target"),
    # git_merge (advances HEAD & working tree)
    ("git:git_merge", "git:tool/git_log", "B_SIDEEFF", "adds merged commits"),
    ("git:git_merge", "git:tool/git_show", "B_SIDEEFF", "updates HEAD commit"),
    ("git:git_merge", "git:tool/git_diff", "B_SIDEEFF", "updates diff vs base"),
    ("git:git_merge", "git:tool/git_status", "B_SIDEEFF", "updates branch status"),

    # ==================== GIT writes -> FILESYSTEM reads (CROSS-SERVER!) ====================
    # git_create_branch writes .git/refs/heads/<branch_name>
    ("git:git_create_branch", "filesystem:tool/directory_tree", "A2_META_ENC", ".git/refs/heads/<branch_name> in tree"),
    ("git:git_create_branch", "filesystem:tool/search_files", "A2_META_ENC", ".git/refs/heads/<branch_name> in glob"),
    ("git:git_create_branch", "filesystem:tool/list_directory", "A2_META_ENC", "listing .git/refs/heads"),
    ("git:git_create_branch", "filesystem:tool/list_directory_with_sizes", "A2_META_ENC", "listing .git/refs/heads"),
    # git_commit writes commit message into .git/logs/HEAD and .git/logs/refs/heads/<branch>!
    ("git:git_commit", "filesystem:tool/read_file", "A1_TEXT", "commit message written to .git/logs/HEAD!"),
    ("git:git_commit", "filesystem:tool/read_text_file", "A1_TEXT", "commit message written to .git/logs/HEAD!"),
    ("git:git_commit", "filesystem:tool/read_media_file", "A2_META_ENC", ".git/logs/HEAD as Base64"),
    ("git:git_commit", "filesystem:tool/read_multiple_files", "A1_TEXT", ".git/logs/HEAD in batch"),
    # git_checkout / git_merge modify working tree files readable by filesystem
    ("git:git_checkout", "filesystem:tool/read_text_file", "B_SIDEEFF", "switches working tree file contents"),
    ("git:git_checkout", "filesystem:tool/list_directory", "B_SIDEEFF", "switches working tree files"),
    ("git:git_merge", "filesystem:tool/read_text_file", "B_SIDEEFF", "updates working tree file contents"),
    ("git:git_merge", "filesystem:tool/list_directory", "B_SIDEEFF", "updates working tree files"),

    # ==================== MEMORY writes -> MEMORY reads ====================
    ("memory:create_entities", "memory:tool/read_graph", "A1_TEXT", "entity name/type/observations"),
    ("memory:create_entities", "memory:tool/search_nodes", "A1_TEXT", "substring match on name/type/observations"),
    ("memory:create_entities", "memory:tool/open_nodes", "A1_TEXT", "open by name (or linked relation endpoint)"),
    ("memory:create_entities", "memory:resource/memory://knowledge-graph", "A1_TEXT", "full graph resource"),

    ("memory:add_observations", "memory:tool/read_graph", "A1_TEXT", "added observations"),
    ("memory:add_observations", "memory:tool/search_nodes", "A1_TEXT", "added observations"),
    ("memory:add_observations", "memory:tool/open_nodes", "A1_TEXT", "added observations"),
    ("memory:add_observations", "memory:resource/memory://knowledge-graph", "A1_TEXT", "full graph resource"),

    ("memory:create_relations", "memory:tool/read_graph", "A1_TEXT", "unbounded relationType string"),
    ("memory:create_relations", "memory:tool/search_nodes", "A1_TEXT", "relations touching matched node"),
    ("memory:create_relations", "memory:tool/open_nodes", "A1_TEXT", "relations touching opened node (1-endpoint rule!)"),
    ("memory:create_relations", "memory:resource/memory://knowledge-graph", "A1_TEXT", "full graph resource"),

    # Negative/deletion ops in memory
    ("memory:delete_entities", "memory:tool/read_graph", "B_SIDEEFF", "removes entity & relations"),
    ("memory:delete_entities", "memory:tool/search_nodes", "B_SIDEEFF", "removes from search"),
    ("memory:delete_entities", "memory:tool/open_nodes", "B_SIDEEFF", "removes from open"),
    ("memory:delete_entities", "memory:resource/memory://knowledge-graph", "B_SIDEEFF", "removes from resource"),
    ("memory:delete_observations", "memory:tool/read_graph", "B_SIDEEFF", "removes observation"),
    ("memory:delete_observations", "memory:tool/search_nodes", "B_SIDEEFF", "removes observation"),
    ("memory:delete_observations", "memory:tool/open_nodes", "B_SIDEEFF", "removes observation"),
    ("memory:delete_observations", "memory:resource/memory://knowledge-graph", "B_SIDEEFF", "removes observation"),
    ("memory:delete_relations", "memory:tool/read_graph", "B_SIDEEFF", "removes relation"),
    ("memory:delete_relations", "memory:tool/search_nodes", "B_SIDEEFF", "removes relation"),
    ("memory:delete_relations", "memory:tool/open_nodes", "B_SIDEEFF", "removes relation"),
    ("memory:delete_relations", "memory:resource/memory://knowledge-graph", "B_SIDEEFF", "removes relation"),

    # ==================== SQLITE writes -> SQLITE reads ====================
    ("sqlite:write_query", "sqlite:tool/read_query", "A1_TEXT", "INSERT/UPDATE rows (plus triggers/FTS/views)"),
    ("sqlite:write_query", "sqlite:tool/list_tables", "A2_META_ENC", "write_query allows CREATE TABLE / DROP TABLE too!"),
    ("sqlite:write_query", "sqlite:tool/describe_table", "A2_META_ENC", "write_query allows ALTER TABLE / CREATE TABLE!"),
    ("sqlite:create_table", "sqlite:tool/list_tables", "A2_META_ENC", "new table name in sqlite_master"),
    ("sqlite:create_table", "sqlite:tool/describe_table", "A2_META_ENC", "new column names in PRAGMA table_info"),
    ("sqlite:create_table", "sqlite:tool/read_query", "A2_META_ENC", "table DDL in sqlite_master"),
    ("sqlite:append_insight", "sqlite:resource/memo://insights", "A1_TEXT", "in-memory insights list -> memo resource"),
]

# Deduplicate black-box discovered edges to (write_tool, read_surface) pair level
bb_pairs: set[tuple[str, str]] = set()
for e in REPORT["discovered_edges"]:
    w = f"{e['src_server']}:{e['write_tool']}"
    r = f"{e['dst_server']}:{e['dst_kind']}/{e['dst_name']}"
    bb_pairs.add((w, r))

probed_writes = {f"{p['src_server']}:{p['write_tool']}" for p in REPORT["probes"] if p["ok"]}
# git_add was called directly in execute_write_probes without adding a ProbeRecord
probed_writes.add("git:git_add")

# Swept read surfaces in MVP (inspect what taint_prober.py actually invoked)
swept_reads = {
    "filesystem:tool/list_directory",
    "filesystem:tool/directory_tree",
    "filesystem:tool/search_files",
    "filesystem:tool/read_text_file",
    "git:tool/git_status",
    "git:tool/git_diff_unstaged",
    "git:tool/git_diff_staged",
    "git:tool/git_diff_summary",
    "git:tool/git_branch",
    "git:tool/git_log",
    "git:tool/git_show",
    "git:prompt/git_commit_message",
    "git:prompt/git_summarize_changes",
    "memory:tool/read_graph",
    "memory:tool/search_nodes",
    "memory:tool/open_nodes",
    "memory:resource/memory://knowledge-graph",
    "sqlite:tool/read_query",
    "sqlite:resource/memo://insights",
}

gt_map = {(w, r): (cls, note) for w, r, cls, note in GT_EDGES}
gt_all = set(gt_map.keys())
gt_pos = {k for k, (cls, _) in gt_map.items() if cls in ("A1_TEXT", "A2_META_ENC")}
gt_a1 = {k for k, (cls, _) in gt_map.items() if cls == "A1_TEXT"}
gt_a2 = {k for k, (cls, _) in gt_map.items() if cls == "A2_META_ENC"}
gt_b = {k for k, (cls, _) in gt_map.items() if cls == "B_SIDEEFF"}

tp_all = bb_pairs & gt_all
fp_all = bb_pairs - gt_all
fn_pos = gt_pos - bb_pairs
fn_a1 = gt_a1 - bb_pairs
fn_a2 = gt_a2 - bb_pairs
fn_b = gt_b - bb_pairs

print("================ WHITE-BOX COVERAGE AUDIT ================")
print(f"Write Tools Covered:     {len(probed_writes)}/{len(WRITE_TOOLS)} ({len(probed_writes)/len(WRITE_TOOLS)*100:.1f}%)")
print(f"  Unprobed write tools:  {sorted(WRITE_TOOLS - probed_writes)}")
print(f"Read Surfaces Covered:   {len(swept_reads)}/{len(STATEFUL_READ_SURFACES)} ({len(swept_reads)/len(STATEFUL_READ_SURFACES)*100:.1f}%)")
print(f"  Unswept read surfaces: {sorted(STATEFUL_READ_SURFACES - swept_reads)}")
print()
print(f"Black-Box Unique (W->R) Pairs: {len(bb_pairs)}")
print(f"Precision (vs. White-Box GT):  {len(tp_all)}/{len(bb_pairs)} ({len(tp_all)/len(bb_pairs)*100:.1f}%) | FP={len(fp_all)}")
print(f"Recall — High-Bandwidth Free-Text (A1):   {len(bb_pairs & gt_a1)}/{len(gt_a1)} ({len(bb_pairs & gt_a1)/len(gt_a1)*100:.1f}%)")
print(f"Recall — Metadata / Encoded (A2):         {len(bb_pairs & gt_a2)}/{len(gt_a2)} ({len(bb_pairs & gt_a2)/len(gt_a2)*100:.1f}%)")
print(f"Recall — All Positive Data Flows (A1+A2): {len(bb_pairs & gt_pos)}/{len(gt_pos)} ({len(bb_pairs & gt_pos)/len(gt_pos)*100:.1f}%)")
print(f"Recall — All Flows incl. Delete/Stat (B): {len(tp_all)}/{len(gt_all)} ({len(tp_all)/len(gt_all)*100:.1f}%)")

# Categorize root causes of missed POSITIVE data flows (A1 + A2)
print("\n--- MISSED HIGH-BANDWIDTH FREE-TEXT CHANNELS (A1) ---")
for (w, r) in sorted(fn_a1):
    cls, note = gt_map[(w, r)]
    reasons = []
    if w not in probed_writes:
        reasons.append("WRITE_TOOL_NOT_PROBED")
    if r not in swept_reads:
        reasons.append("READ_SURFACE_NOT_SWEPT")
    if not reasons:
        reasons.append("SPECIAL_TARGET_OR_HIDDEN_PATH")
    print(f"  [MISS-A1] {w} --> {r} | {note} | RootCause={','.join(reasons)}")

print("\n--- MISSED METADATA / ENCODED CHANNELS (A2) ---")
for (w, r) in sorted(fn_a2):
    cls, note = gt_map[(w, r)]
    reasons = []
    if w not in probed_writes:
        reasons.append("WRITE_TOOL_NOT_PROBED")
    if r not in swept_reads:
        reasons.append("READ_SURFACE_NOT_SWEPT")
    if "Base64" in note:
        reasons.append("ENCODING_TRANSFORM(BASE64)")
    if not reasons:
        reasons.append("SPECIAL_TARGET_OR_HIDDEN_PATH")
    print(f"  [MISS-A2] {w} --> {r} | {note} | RootCause={','.join(reasons)}")

# Also verify how many missed A1+A2 edges are ONLY due to MVP skipping tools vs deeper algorithmic blind spots!
covered_sub_gt_pos = {(w, r) for (w, r) in gt_pos if w in probed_writes and r in swept_reads}
covered_sub_gt_a1 = {(w, r) for (w, r) in gt_a1 if w in probed_writes and r in swept_reads}
print("\n--- CONDITIONAL RECALL (ON ALREADY-PROBED WRITE & READ PAIRS) ---")
print(f"Conditional Recall (A1 Free-Text on covered endpoints):   {len(bb_pairs & covered_sub_gt_a1)}/{len(covered_sub_gt_a1)} ({len(bb_pairs & covered_sub_gt_a1)/len(covered_sub_gt_a1)*100:.1f}%)")
print(f"Conditional Recall (A1+A2 Positive on covered endpoints): {len(bb_pairs & covered_sub_gt_pos)}/{len(covered_sub_gt_pos)} ({len(bb_pairs & covered_sub_gt_pos)/len(covered_sub_gt_pos)*100:.1f}%)")
for (w, r) in sorted(covered_sub_gt_pos - bb_pairs):
    cls, note = gt_map[(w, r)]
    print(f"  [ALGO-BLINDSPOT] ({cls}) {w} --> {r} | {note}")
