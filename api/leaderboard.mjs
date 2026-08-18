import { handleRoute } from './_core.mjs';

export default {
  fetch(request) {
    return handleRoute(request, '/leaderboard');
  }
};
