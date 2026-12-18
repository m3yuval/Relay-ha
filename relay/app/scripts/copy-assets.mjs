import { copyFileSync, mkdirSync } from 'node:fs';

mkdirSync('dist/ui', { recursive: true });
copyFileSync('src/ui/app.css', 'dist/ui/app.css');
copyFileSync('src/ui/app.js', 'dist/ui/app.js');
copyFileSync('src/ui/logo.png', 'dist/ui/logo.png');
copyFileSync('src/ui/favicon.png', 'dist/ui/favicon.png');
