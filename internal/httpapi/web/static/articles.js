// The article watch's page.  An admin may have the model read a pending or failed article at
// once rather than at the next reading of the sources; the page is read again once it has.
document.querySelectorAll('button.read-article').forEach((button) => {
  button.addEventListener('click', async () => {
    const back = busy(button, 'reading…');
    try {
      await apiCall('POST', `/v1/articles/${button.dataset.id}/read`);
    } catch (err) {
      back();
      notice(err.message);
      return;
    }
    location.reload();
  });
});
