const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('ghostbrowserDesktop', {
  selectEvidenceFiles: () => ipcRenderer.invoke('ghostbrowser:selectEvidenceFiles'),
  selectProfileDir: () => ipcRenderer.invoke('ghostbrowser:selectProfileDir'),
});
