import { Routes } from '@angular/router';

import { authGuard } from './auth.guard';
import { ChatPage } from './chat/chat';
import { HomePage } from './home/home';

export const routes: Routes = [
  { path: '', component: HomePage, title: 'Secure Channel' },
  { path: 'chat', component: ChatPage, canActivate: [authGuard], title: 'Повідомлення — Secure Channel' },
  { path: '**', redirectTo: '' },
];
