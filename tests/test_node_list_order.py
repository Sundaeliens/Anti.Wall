from queue import Queue
import tkinter as tk
from tkinter import ttk
import unittest
from unittest.mock import Mock

from antigravity_node_picker import Picker


class NodeListOrderTests(unittest.TestCase):
    def setUp(self):
        try:
            self.root = tk.Tk()
        except tk.TclError as error:
            self.skipTest(f"Tk display unavailable: {error}")
        self.root.geometry("420x140+10000+10000")
        self.addCleanup(self.root.destroy)
        self.picker = p = Picker.__new__(Picker)
        p.root = self.root
        p.tree = ttk.Treeview(self.root, columns=("node", "group", "delay"), show="headings")
        p.tree.pack(fill="both", expand=True)
        p._build_node_filters(ttk.Frame(self.root))
        p.all_button = ttk.Button(self.root)
        p.group_combo.configure(values=("all", "A", "B"))
        p.group_combo.current(0)
        p.client = "codex"
        p.catalog = {"A": [f"node-{n}" for n in range(20)], "B": ["node-0"]}
        p.states = {"codex": {"choice": ("A", "node-14")}}
        p.candidates, p.results, p.waiting = {}, {}, set()
        p.controls = Mock()
        p.progress = tk.StringVar(self.root)
        p.commands, p.events = Queue(), Queue()
        p.stopped = p.busy = p.closing = False
        # These tests feed events synchronously. Don't schedule poll after the test window closes.
        self.root.after = Mock()
        p.refresh_nodes(reveal=True)
        self.root.update_idletasks()

    def test_live_filter_combines_words_subscription_and_node_name(self):
        p = self.picker
        p.catalog = {"示例订阅": ["东区02|Fast", "东区01|fast", "西区01|Fast"], "其他": ["东区01|Fast"]}
        p.group_combo.configure(values=("全部订阅", *p.catalog))
        p.group_combo.current(0)
        p.search_entry.insert(0, "  东区  FaSt ")
        self.assertEqual(list(p.rows), [("示例订阅", "东区02|Fast"), ("示例订阅", "东区01|fast"), ("其他", "东区01|Fast")])
        self.assertEqual(p.node_matches.get(), "匹配 3 个节点")
        p.search_entry.insert("end", "01 示例")
        self.assertEqual(list(p.rows), [("示例订阅", "东区01|fast")])
        p.group_combo.current(2)
        p.group_combo.event_generate("<<ComboboxSelected>>")
        self.assertFalse(p.rows)
        self.assertEqual(p.node_matches.get(), "没有匹配的节点")
        p.request_test(all_nodes=True)
        p.apply_node()
        self.assertTrue(p.commands.empty())
        p.clear_search.invoke()
        self.assertEqual(p.search_entry.get(), "")
        self.assertEqual(list(p.rows), [("其他", "东区01|Fast")])

    def test_filter_hides_and_restores_candidate_without_applying(self):
        p = self.picker
        choice = ("A", "node-18")
        p.tree.selection_set(p.rows[choice])
        p.pick_result()
        p.tree.yview_moveto(0.75)
        p.node_query.set("node-0")
        self.assertIsNone(p.selected_row())
        self.assertEqual(p.tree.yview()[0], 0)
        self.assertEqual(p.candidates["codex"], choice)
        p.clear_search.invoke()
        self.assertEqual(p.selected_row(), choice)
        self.assertTrue(p.tree.bbox(p.rows[choice]))
        self.assertEqual(p.states["codex"]["choice"], ("A", "node-14"))
        self.assertTrue(p.commands.empty())

    def test_filtered_batch_keeps_its_targets_while_search_changes(self):
        p = self.picker
        p.node_query.set("node-0")
        self.assertEqual(p.all_button["text"], "筛选测速")
        p.request_test(all_nodes=True)
        self.assertEqual(p.commands.get_nowait(), ("probe", [("A", "node-0"), ("B", "node-0")]))
        p.node_query.set("node-14")
        p.events.put(("latency", ("B", "node-0"), 17))
        p.events.put(("latency", ("A", "node-0"), 41))
        p.poll()
        self.assertFalse(p.waiting)
        p.search_entry.delete(0, "end")
        self.assertEqual(p.all_button["text"], "全部测速")
        self.assertEqual(p.tree.set(p.rows["A", "node-0"], "delay"), "41 ms")
        self.assertEqual(p.tree.set(p.rows["B", "node-0"], "delay"), "17 ms")
        self.assertEqual(p.tree.set(p.rows["A", "node-14"], "delay"), "未测")

    def test_changing_target_resets_filters_and_reveals_its_node(self):
        p = self.picker
        p.system = {"choice": ("B", "node-0")}
        p.group_combo.current(1)
        p.node_query.set("node-17")
        p.select_client("system")
        self.assertEqual(p.node_query.get(), "")
        self.assertEqual(p.group_combo.current(), 0)
        self.assertEqual(p.selected_row(), ("B", "node-0"))
        self.assertEqual(len(p.rows), 21)

    def test_single_and_batch_results_keep_order_selection_and_view(self):
        p = self.picker
        p.tree.yview_moveto(0.5)
        rows, selection, view = p.tree.get_children(), p.tree.selection(), p.tree.yview()
        self.assertGreater(view[0], 0)
        for all_nodes in (False, True):
            p.request_test(all_nodes)
            command, choices = p.commands.get_nowait()
            self.assertEqual(command, "probe")
            for n, choice in enumerate(reversed(choices)):
                p.events.put(("latency", choice, n + 1))
            p.poll()
            self.assertFalse(p.waiting)
            self.assertEqual(p.tree.get_children(), rows)
            self.assertEqual(p.tree.selection(), selection)
            self.assertEqual(p.tree.yview(), view)
            self.assertEqual(p.tree.set(p.rows[choices[-1]], "delay"), "1 ms")
        for filter_index, groups in ((1, ["A"]), (2, ["B"]), (0, ["A", "B"])):
            p.group_combo.current(filter_index)
            p.refresh_nodes()
            expected = [(group, node) for group in groups for node in p.catalog[group]]
            self.assertEqual([p.row_choices[row] for row in p.tree.get_children()], expected)

    def test_probe_failure_clears_pending_labels_in_place(self):
        p = self.picker
        p.pending_enable = None
        p.hidden_to_tray = True
        p.status = tk.StringVar(self.root)
        selected = p.tree.selection()
        p.request_test(all_nodes=True)
        self.assertEqual(p.tree.set(selected[0], "delay"), "测速中…")
        p.handle(("failed", "probe", "probe failed"))
        self.assertEqual(p.tree.selection(), selected)
        self.assertFalse(p.waiting)
        self.assertEqual(p.tree.set(selected[0], "delay"), "未测")
