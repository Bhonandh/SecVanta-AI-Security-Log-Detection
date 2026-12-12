export function alertLabel(type) {
  return type === 'lateral_movement'
    ? 'Multiple accounts accessed from one source'
    : type?.replaceAll('_', ' ') || 'Detection';
}