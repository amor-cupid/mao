import SwiftUI

/// MVP UI: paste links, pick a node, flip the switch. No subscription
/// fetching, no rule editor, no per-app routing — those are later
/// milestones (PLAN.md).
struct ContentView: View {
  @StateObject private var model = TunnelModel()
  @State private var pasted = ""
  @State private var showingPaste = false

  var body: some View {
    NavigationView {
      List {
        Section {
          Toggle("隧道", isOn: Binding(
            get: { model.connected },
            set: { on in Task { on ? await model.start() : model.stop() } }
          ))
          .disabled(model.selected == nil)
          if let error = model.error {
            Text(error).font(.footnote).foregroundColor(.red)
          }
        }
        Section("节点") {
          ForEach(model.nodes) { node in
            Button {
              model.selected = node
            } label: {
              HStack {
                VStack(alignment: .leading) {
                  Text(node.name).foregroundColor(.primary)
                  Text("\(node.protocolName) · \(node.server):\(node.port)")
                    .font(.caption).foregroundColor(.secondary)
                }
                Spacer()
                if model.selected?.id == node.id {
                  Image(systemName: "checkmark").foregroundColor(.accentColor)
                }
              }
            }
          }
          .onDelete { model.delete(at: $0) }
        }
      }
      .navigationTitle("mao")
      .toolbar {
        Button("粘贴链接") { showingPaste = true }
      }
      .sheet(isPresented: $showingPaste) {
        NavigationView {
          VStack {
            TextEditor(text: $pasted)
              .font(.system(.footnote, design: .monospaced))
              .border(Color.secondary.opacity(0.3))
            Text("支持 tsubasa://、hysteria2://、anytls://、vless://（Reality），一行一条")
              .font(.caption).foregroundColor(.secondary)
          }
          .padding()
          .navigationTitle("添加节点")
          .toolbar {
            ToolbarItem(placement: .cancellationAction) {
              Button("取消") { showingPaste = false }
            }
            ToolbarItem(placement: .confirmationAction) {
              Button("添加") {
                model.addLinks(pasted)
                pasted = ""
                showingPaste = false
              }
            }
          }
        }
      }
      .task { await model.load() }
    }
  }
}
