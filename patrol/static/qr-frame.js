/* Local jsQR reader shared by patrol, equipment and manufacturing. */
window.createQRFrameReader = function createQRFrameReader(video, decode) {
  const canvas = document.createElement('canvas');
  const context = canvas.getContext('2d', { willReadFrequently: true });
  if (!context) throw new Error('canvas');

  return function readFrame() {
    const scale = Math.min(1, 960 / Math.max(video.videoWidth, video.videoHeight));
    const width = Math.max(1, Math.round(video.videoWidth * scale));
    const height = Math.max(1, Math.round(video.videoHeight * scale));
    if (canvas.width !== width) canvas.width = width;
    if (canvas.height !== height) canvas.height = height;
    context.drawImage(video, 0, 0, width, height);
    const read = () => decode(context.getImageData(0, 0, width, height).data, width, height);
    const result = read();
    if (!result) return [];

    // jsQR returns one code per read. On a successful frame only, mask its
    // outline and look for a second label without sampling a later frame.
    if (result.location) {
      const { topLeftCorner, topRightCorner, bottomRightCorner, bottomLeftCorner } = result.location;
      context.beginPath();
      context.moveTo(topLeftCorner.x, topLeftCorner.y);
      for (const corner of [topRightCorner, bottomRightCorner, bottomLeftCorner]) {
        context.lineTo(corner.x, corner.y);
      }
      context.closePath();
      context.fillStyle = '#fff';
      context.fill();
      const other = read();
      if (other) return [result.data, other.data];
    }
    return [result.data];
  };
};
