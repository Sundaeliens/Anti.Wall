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
        p.group_combo = ttk.Combobox(self.root, values=("all", "A", "B"))
        p.group_combo.current(0)
        p.client = "codex"
        p.catalog = {"A": [f"node-{n}" for n in range(20)], "B": ["node-0"]}
        p.states = {"codex": {"choice": ("A", "node-14")}}
        p.candidates, p.results, p.waiting = {}, {}, set()
        p.controls = Mock()
        p.progress = tk.StringVar(self.root)
        p.commands, p.events = Queue(), Queue()
        p.stopped = p.busy = p.closing = False
        p.refresh_nodes(reveal=True)
        self.root.update_idletasks()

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
