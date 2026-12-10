export default function LiveSkeleton({ label, rows = 4 }) {
  return <div className="live-loading-skeleton" role="status" aria-busy="true" aria-label={label}>
    {Array.from({ length: rows }, (_, index) => <i key={index} />)}
  </div>;
}
