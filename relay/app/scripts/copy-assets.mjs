import { copyFileSync, mkdirSync } from 'node:fs';

mkdirSync('dist/ui', { recursive: true });
copyFileSync('src/ui/app.css', 'dist/ui/app.css');
copyFileSync('src/ui/app.js', 'dist/ui/app.js');
