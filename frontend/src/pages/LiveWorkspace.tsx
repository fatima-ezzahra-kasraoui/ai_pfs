import { useState } from "react";
import { ChatComposer } from "../components/workspace/ChatComposer";
import { ChatPanel } from "../components/workspace/ChatPanel";
import { ConversationSidebar } from "../components/workspace/ConversationSidebar";
import { SecurityInspector } from "../components/workspace/SecurityInspector";
import { WorkspaceHeader } from "../components/workspace/WorkspaceHeader";
import { useWorkspace } from "../components/workspace/useWorkspace";
import "./LiveWorkspace.css";

/** AI Agent Workspace : conversations · chat · Security Inspector, sur toute la hauteur disponible. */
export default function LiveWorkspace() {
  const ws = useWorkspace();
  const [listOpen, setListOpen] = useState(false);
  const [inspectorOpen, setInspectorOpen] = useState(false);
  const selected = ws.runs.find((r) => r.id === ws.selectedId);
  const position = ws.runs.filter((r) => !r.pending).findIndex((r) => r.id === ws.selectedId) + 1;

  return (
    <section className="ws" aria-label="AI Agent Workspace">
      <ConversationSidebar
        conversations={ws.conversations} activeId={ws.activeId} loading={ws.loading} open={listOpen}
        onSelect={(id) => { ws.switchTo(id); setListOpen(false); }}
        onCreate={() => { void ws.create(); setListOpen(false); }}
        onRename={ws.rename} onArchive={ws.archive}
      />
      <div className="ws-chat">
        <WorkspaceHeader
          listOpen={listOpen} inspectorOpen={inspectorOpen}
          onToggleList={() => { setListOpen((v) => !v); setInspectorOpen(false); }}
          onToggleInspector={() => { setInspectorOpen((v) => !v); setListOpen(false); }}
        />
        {ws.error && (
          <div role="alert" className="ws-error">
            <span>{ws.error}</span>
            <button type="button" onClick={ws.clearError} aria-label="Fermer le message d'erreur">Fermer</button>
          </div>
        )}
        <ChatPanel runs={ws.runs} selectedId={ws.selectedId} hasConversation={!!ws.activeId} onInspect={(id) => { ws.setSelectedId(id); setInspectorOpen(true); setListOpen(false); }} />
        <ChatComposer disabled={!ws.activeId} sending={ws.sending} onSend={ws.send} />
      </div>
      <SecurityInspector run={selected} position={position} open={inspectorOpen} />
    </section>
  );
}
