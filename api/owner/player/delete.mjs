import { handleRoute } from '../../_core.mjs';

export default {
  fetch(request) {
    return handleRoute(request, '/owner/player/delete');
  }
};
