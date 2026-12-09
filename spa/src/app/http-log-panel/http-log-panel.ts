import { DatePipe, JsonPipe, KeyValuePipe } from '@angular/common';
import { Component, inject } from '@angular/core';

import { HttpLogService } from '../http-log.service';

@Component({
  selector: 'app-http-log-panel',
  imports: [DatePipe, JsonPipe, KeyValuePipe],
  templateUrl: './http-log-panel.html',
  styleUrl: './http-log-panel.css',
})
export class HttpLogPanel {
  protected readonly log = inject(HttpLogService);
  protected readonly keepOrder = () => 0;
}
