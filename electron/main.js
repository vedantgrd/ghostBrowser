const { app, BrowserWindow, dialog, ipcMain } = require('electron');
const path = require('path');

function createWindow() {
  const win = new BrowserWindow({
    width: 1440,
    height: 900,
    minWidth: 1080,
    minHeight: 700,
    backgroundColor: '#080b12',
    title: 'GhostBrowser — Forensic Reconstruction',
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration: false,
      sandbox: true,
    },
  });

  const devUrl = process.env.GHOSTBROWSER_URL || 'http://127.0.0.1:5173';
  win.loadURL(devUrl);
}

ipcMain.handle('ghostbrowser:selectEvidenceFiles', async () => {
  const res = await dialog.showOpenDialog({
    title: 'Select Authorized Browser Forensic Artifacts (Read-Only)',
    properties: ['openFile', 'multiSelections'],
  });
  return res.canceled ? [] : res.filePaths;
});

ipcMain.handle('ghostbrowser:selectProfileDir', async () => {
  const res = await dialog.showOpenDialog({
    title: 'Select Authorized Browser Profile Directory (Read-Only)',
    properties: ['openDirectory'],
  });
  return res.canceled ? null : res.filePaths[0];
});

app.whenReady().then(createWindow);
app.on('window-all-closed', () => {
  if (process.platform !== 'darwin') app.quit();
});
