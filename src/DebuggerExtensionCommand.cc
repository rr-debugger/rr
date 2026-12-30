/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "DebuggerExtensionCommand.h"

#include <sstream>

#include "ReplayTask.h"
#include "TraceFrame.h"
#include "log.h"
#include "util.h"

using namespace std;

namespace rr {

static SimpleDebuggerExtensionCommand elapsed_time(
    "elapsed-time",
    "Print elapsed time (in seconds) since the start of the trace, in the"
    " 'record' timeline.",
    [](GdbServer&, Task* t, const vector<string>&) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }

      ReplayTask* replay_t = static_cast<ReplayTask*>(t);
      double elapsed_time = replay_t->current_trace_frame().monotonic_time() -
                            replay_t->session().get_trace_start_time();

      return string("Elapsed Time (s): ") + to_string(elapsed_time);
    });

static SimpleDebuggerExtensionCommand absolute_time(
    "absolute-time",
    "Print absolute time (in seconds) from the monotonic clock in the"
    " 'record' timeline.",
    [](GdbServer&, Task* t, const vector<string>&) {
      auto replay_t = static_cast<ReplayTask*>(t);
      auto elapsed_time = replay_t->current_trace_frame().monotonic_time();

      return string("Absolute Time (s): ") + to_string(elapsed_time);
    });

static SimpleDebuggerExtensionCommand when(
    "when", "Print the number of the last completely replayed rr event.",
    [](GdbServer&, Task* t, const vector<string>&) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      // The current event has not been completely replayed, so
      // we report the number of the previuos event.
      return string("Completed event: ") +
             to_string(
                 static_cast<ReplayTask*>(t)->current_trace_frame().time() - 1);
    });

static SimpleDebuggerExtensionCommand when_ticks(
    "when-ticks", "Print the current rr tick count for the current thread.",
    [](GdbServer&, Task* t, const vector<string>&) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      return string("Current tick: ") + to_string(t->tick_count());
    });

static SimpleDebuggerExtensionCommand when_tid(
    "when-tid", "Print the real tid for the current thread.",
    [](GdbServer&, Task* t, const vector<string>&) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      return string("Current tid: ") + to_string(t->tid);
    });

static SimpleDebuggerExtensionCommand info_recording(
    "info recording",
    "Print the path of the recording RR is"
    " currently replaying.",
    [](GdbServer&, Task* t, const vector<string>&) {
      auto task = static_cast<ReplayTask*>(t);
      auto trace_dir = task->session().as_replay()->trace_reader().dir();

      return string("Path of recording: \"") + json_escape(trace_dir) + string("\"");
    });

static SimpleDebuggerExtensionCommand when_end(
    "when-end", "Print the number of the last rr event in the recording.",
    [](GdbServer&, Task* t, const vector<string>&) {
      auto task = static_cast<ReplayTask*>(t);
      auto seek_reader(task->session().as_replay()->trace_reader());
      FrameTime time;
      for (;;) {
        auto result = seek_reader.read_task_event(&time);
        if (result.type() == TraceTaskEvent::Type::NONE) {
          break;
        }
      }
      return string("Event at end of recording: ") + to_string(time);
    });

static std::vector<ReplayTimeline::Mark> back_stack;
static ReplayTimeline::Mark current_history_cp;
static std::vector<ReplayTimeline::Mark> forward_stack;
static SimpleDebuggerExtensionCommand rr_history_push(
    "rr-history-push", "Push an entry into the rr history.",
    [](GdbServer& gdb_server, Task* t, const vector<string>&) {
      if (!gdb_server.timeline()) {
        return string("Command requires a full debugging session.");
      }
      if (!t->session().is_replaying()) {
        // Don't create new history state inside a diversion
        return string();
      }
      if (current_history_cp) {
        back_stack.push_back(current_history_cp);
      }
      current_history_cp = gdb_server.timeline()->mark();
      forward_stack.clear();
      return string();
    });
static SimpleDebuggerExtensionCommand back(
    "back", "Go back one entry in the rr history.",
    [](GdbServer& gdb_server, Task* t, const vector<string>&) {
      if (!gdb_server.timeline()) {
        return string("Command requires a full debugging session.");
      }
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      if (back_stack.size() == 0) {
        return string("Can't go back. No more history entries.");
      }
      forward_stack.push_back(current_history_cp);
      current_history_cp = back_stack.back();
      back_stack.pop_back();
      gdb_server.timeline()->seek_to_mark(current_history_cp);
      return string();
    });
static SimpleDebuggerExtensionCommand forward(
    "forward", "Go forward one entry in the rr history.",
    [](GdbServer& gdb_server, Task* t, const vector<string>&) {
      if (!gdb_server.timeline()) {
        return string("Command requires a full debugging session.");
      }
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      if (forward_stack.size() == 0) {
        return string("Can't go forward. No more history entries.");
      }
      back_stack.push_back(current_history_cp);
      current_history_cp = forward_stack.back();
      forward_stack.pop_back();
      gdb_server.timeline()->seek_to_mark(current_history_cp);
      return string();
    });
static RefreshDebuggerExtensionCommand seek(
    "seek", "Seek to a given rr event.",
    [](GdbServer& gdb_server, Task* t, const vector<string>& args) {
      if (!t->session().is_replaying()) {
        return DebuggerExtensionCommandHandler::cmd_end_diversion();
      }
      if (args.size() == 0) {
        return string("Seek argument expected");
      }
      if (args.size() > 1) {
        return string("Additional parameters not supported");
      }
      char* end;
      long long time = strtoll(args[0].c_str(), &end, 10);
      if (args[0].empty() || *end || time <= 0) {
        return string("Invalid event number: ") + args[0];
      }
      gdb_server.timeline()->seek_to_event(FrameTime(time));
      gdb_server.expect_phantom_continue();
      return string("Seeked to event ") +
        to_string(gdb_server.timeline()->mark().time());
});

static SimpleDebuggerExtensionCommand patch_stub(
    "rr-patch-stub",
    "For debuggers' unwinders: describe the extended jump patch (syscall\n"
    "patch stub) that contains the address ADDR (default: the current pc).\n"
    "Prints nothing if there is none, or if the recording doesn't describe\n"
    "it. Otherwise prints start=ADDR template=ADDR return=ADDR. The template\n"
    "is a copy of the stub's code in librrpreload whose CFI also applies to\n"
    "the stub, except that the return address is the one given here.",
    [](GdbServer& gdb_server, Task* t, const vector<string>& args) {
      gdb_server.set_debugger_unwinds_patch_stubs();
      uint64_t addr = t->ip().register_value();
      if (!args.empty()) {
        char* end;
        addr = strtoull(args[0].c_str(), &end, 0);
        if (args[0].empty() || *end) {
          return string("Invalid address ") + args[0];
        }
      }
      const PatchStub* stub = t->vm()->patch_stub_containing(addr);
      if (!stub) {
        return string();
      }
      stringstream ss;
      ss << "start=" << stub->start << " template=" << stub->template_addr
         << " return=" << stub->return_addr;
      return ss.str();
    });

static int gNextCheckpointId = 0;

string invoke_checkpoint(GdbServer& gdb_server, Task*,
                         const vector<string>& args) {
  if (!gdb_server.timeline()) {
    return string("Command requires a full debugging session.");
  }
  const string& where = args[0];
  if (gdb_server.in_debuggee_end_state) {
    return string("The program is not being run.");
  }
  int checkpoint_id = ++gNextCheckpointId;
  GdbServer::Checkpoint::Explicit e;
  if (gdb_server.timeline()->can_add_checkpoint()) {
    e = GdbServer::Checkpoint::EXPLICIT;
  } else {
    e = GdbServer::Checkpoint::NOT_EXPLICIT;
  }
  gdb_server.checkpoints[checkpoint_id] = GdbServer::Checkpoint(
      *gdb_server.timeline(), gdb_server.last_continue_task, e, where);
  return string("Checkpoint ") + to_string(checkpoint_id) + " at " + where;
}
static SimpleDebuggerExtensionCommand checkpoint(
  "checkpoint",
  "create a checkpoint representing a point in the execution\n"
  "use the 'restart' command to return to the checkpoint",
  invoke_checkpoint);

string invoke_delete_checkpoint(GdbServer& gdb_server, Task*,
                                const vector<string>& args) {
  if (args.size() < 1) {
    return "'delete checkpoint' requires an argument";
  }
  if (!gdb_server.timeline()) {
    return string("Command requires a full debugging session.");
  }
  char* endptr;
  long id = strtol(args[0].c_str(), &endptr, 10);
  if (*endptr) {
    return string("Invalid checkpoint number ") + args[0] + ".";
  }
  auto it = gdb_server.checkpoints.find(id);
  if (it != gdb_server.checkpoints.end()) {
    if (it->second.is_explicit == GdbServer::Checkpoint::EXPLICIT) {
      gdb_server.timeline()->remove_explicit_checkpoint(it->second.mark);
    }
    gdb_server.checkpoints.erase(it);
    return string("Deleted checkpoint ") + to_string(id) + ".";
  } else {
    return string("No checkpoint number ") + to_string(id) + ".";
  }
}
static SimpleDebuggerExtensionCommand delete_checkpoint(
  "delete checkpoint",
  "remove a checkpoint created with the 'checkpoint' command",
  invoke_delete_checkpoint);

string invoke_info_checkpoints(GdbServer& gdb_server, Task*,
                               const vector<string>&) {
  if (gdb_server.checkpoints.size() == 0) {
    return "No checkpoints.";
  }
  string out = "ID\tWhen\tWhere";
  for (auto& c : gdb_server.checkpoints) {
    out += string("\n") + to_string(c.first) + "\t" +
           to_string(c.second.mark.time()) + "\t" + c.second.where;
  }
  return out;
}
static SimpleDebuggerExtensionCommand info_checkpoints(
  "info checkpoints",
  "list all checkpoints created with the 'checkpoint' command",
  invoke_info_checkpoints);

void DebuggerExtensionCommand::init_auto_args() {
  static __attribute__((unused)) int dummy = []() {
    checkpoint.add_auto_arg("rr-where");
    return 0;
  }();
}

} // namespace rr
