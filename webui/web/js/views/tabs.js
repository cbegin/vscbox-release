// Additional workspace tabs: [id, label, component].
import { WorkspaceSettings } from './settings.js';
import { ImageTab, ServicesTab } from './editors.js';
import { SecretsTab, CodeTab } from './credentials.js';

export const extraTabs = [['image', 'Image', ImageTab], ['services', 'Services', ServicesTab], ['secrets', 'Secrets', SecretsTab],
  ['code', 'Code', CodeTab], ['settings', 'Settings', WorkspaceSettings]];
